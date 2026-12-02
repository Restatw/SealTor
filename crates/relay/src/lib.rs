//! Memory-only mailbox relay, as a library so tests can run it in-process.
//!
//! Protocol (one connection may carry many requests):
//! - `MailboxPut { mailbox_id, blob }`  → `MailboxPutOk` | `Error`
//! - `MailboxFetch { secret, max }`     → `MailboxItems { items }`   (does not delete)
//! - `MailboxAck { secret, up_to_seq }` → `MailboxAckOk`             (deletes)
//! - `MailboxClose { secret }`          → `MailboxClosed`            (drops the mailbox)
//!
//! Fetch/ack take the secret; the relay hashes it to the mailbox id, so
//! knowing an id (all contacts do) is not enough to read a mailbox. A fetch
//! also registers the mailbox: deposits into unregistered mailboxes fail.
//!
//! Abuse limits: concurrent connections, frames per connection (token
//! bucket), deposits per mailbox, blob size, items per mailbox, total memory.
//! Blobs are sealed-sender envelopes: the relay never learns who wrote to whom.
//!
//! Operational rule: never write user data to disk, never log mailbox ids.

pub mod store;

use sealtor_proto::limit::TokenBucket;
use sealtor_proto::{ACCESS_REFUSED, Frame, MAX_FETCH_BYTES, MAX_FETCH_ITEMS, mailbox_id_for, read_frame, write_frame};
use sealtor_transport::{BoxStream, Listener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use store::{MailboxStore, PutError};
use tokio::sync::Mutex;

pub use store::{Counters, Limits, Snapshot};

pub type Shared = Arc<Mutex<MailboxStore>>;

/// Connections being served, and connections dropped at the limit.
static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);
static DROPPED_CONNS: AtomicU64 = AtomicU64::new(0);

/// (connections being served, connections dropped since start, limit).
pub fn connections() -> (usize, u64, usize) {
    (
        ACTIVE_CONNS.load(Ordering::Relaxed),
        DROPPED_CONNS.load(Ordering::Relaxed),
        MAX_CONNS,
    )
}

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Connections served at once; more are dropped right away.
const MAX_CONNS: usize = 1024;
/// Frames per connection: burst, then per second.
const CONN_BURST: u32 = 500;
const CONN_PER_SEC: f64 = 50.0;

pub fn new_store(limits: Limits) -> Shared {
    Arc::new(Mutex::new(MailboxStore::new(limits)))
}

/// Accepts connections forever.
pub async fn serve(listener: Box<dyn Listener>, store: Shared) -> std::io::Result<()> {
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNS));
    loop {
        let stream = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            tracing::warn!("connection limit reached; dropping a connection");
            DROPPED_CONNS.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        let store = store.clone();
        ACTIVE_CONNS.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let _slot = slot;
            if let Err(e) = serve_conn(stream, store).await {
                tracing::debug!("connection ended: {e}");
            }
            ACTIVE_CONNS.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

/// Periodic expiry plus aggregate stats (no identifiers).
pub async fn housekeeping(store: Shared, every: Duration) {
    let mut tick = tokio::time::interval(every);
    loop {
        tick.tick().await;
        let mut s = store.lock().await;
        s.expire(Instant::now());
        let (boxes, bytes) = s.stats();
        tracing::info!(boxes, bytes, "relay stats");
    }
}

fn err(reason: &str) -> Frame {
    Frame::Error { reason: reason.into() }
}

async fn serve_conn(mut s: BoxStream, store: Shared) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut rate = TokenBucket::new(CONN_BURST, CONN_PER_SEC, Instant::now());
    // A private relay opens new mailboxes only on connections that showed its code.
    let mut authorized = false;
    loop {
        let frame = match tokio::time::timeout(IDLE_TIMEOUT, read_frame(&mut s)).await {
            Err(_) => return Ok(()),
            Ok(f) => f?,
        };
        let Some(frame) = frame else { return Ok(()) };
        if !rate.allow(Instant::now()) {
            write_frame(&mut s, &err("rate limited")).await?;
            return Ok(());
        }
        let reply = match frame {
            Frame::MailboxPut { mailbox_id, blob } => match store.lock().await.put(mailbox_id, blob, Instant::now()) {
                Ok(_) => Frame::MailboxPutOk,
                Err(PutError::BlobTooLarge) => err("blob too large"),
                Err(PutError::MailboxFull) => err("mailbox full"),
                Err(PutError::RelayFull) => err("relay full"),
                Err(PutError::UnknownMailbox) => err("unknown mailbox"),
                Err(PutError::RateLimited) => err("mailbox rate limited"),
            },
            Frame::Access { code } => {
                if store.lock().await.check_access(&code) {
                    authorized = true;
                    Frame::AccessOk
                } else {
                    // Wrong: say so and hang up, so every guess costs a new circuit.
                    write_frame(&mut s, &err(ACCESS_REFUSED)).await?;
                    return Ok(());
                }
            }
            Frame::MailboxFetch { secret, max } => {
                let max = max.clamp(1, MAX_FETCH_ITEMS) as usize;
                let id = mailbox_id_for(&secret);
                let now = Instant::now();
                let mut st = store.lock().await;
                if st.refuse_without_access(authorized, &id) {
                    drop(st);
                    write_frame(&mut s, &err(ACCESS_REFUSED)).await?;
                    return Ok(());
                }
                if st.register(id, now) {
                    Frame::MailboxItems {
                        items: st.fetch(&id, max, MAX_FETCH_BYTES, now),
                    }
                } else {
                    err("relay full")
                }
            }
            Frame::MailboxAck { secret, up_to_seq } => {
                store.lock().await.ack(&mailbox_id_for(&secret), up_to_seq);
                Frame::MailboxAckOk
            }
            Frame::MailboxClose { secret } => {
                store.lock().await.close(&mailbox_id_for(&secret));
                Frame::MailboxClosed
            }
            _ => {
                write_frame(&mut s, &err("unsupported frame")).await?;
                return Ok(());
            }
        };
        write_frame(&mut s, &reply).await?;
    }
}
