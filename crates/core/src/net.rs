//! Network workers.
//!
//! Inbound, two paths that end in the same unseal + decrypt + authorize + store
//! code (`e2ee::unseal`, `e2ee::open`):
//! - direct:  peer connects to our listener, sends `Hello` then `Envelope`s; we
//!   `Ack` each stored one, or `Reject` it for good;
//! - relay:   we poll our mailboxes, each item is an envelope; we store
//!   everything first and only then ack the batch to the relay.
//!
//! Outbound, per target device: encrypt once (cached in the outbox), try direct
//! (if it has an address); whatever was not acked goes to all of the device's
//! relay mailboxes; anything that failed both ways is retried with backoff.
//!
//! Delivery is at-least-once everywhere; receivers de-duplicate by `message_id`.

use crate::e2ee::{self, Opened};
use crate::{CoreError, Event, Inner, now_ms, short_hex};
use sealtor_proto::limit::TokenBucket;
use sealtor_proto::{Frame, MAX_FETCH_ITEMS, PROTOCOL_VERSION, Sealed, read_frame, write_frame};
use sealtor_storage::{ContactMailbox, MessageKind, MyMailbox, OutboxItem};
use sealtor_transport::{BoxStream, Lane, Listener};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use uuid::Uuid;

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type NetResult<T> = std::result::Result<T, BoxError>;

const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
// Tor onion connections can take a while to establish.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
const OUTBOX_POLL: Duration = Duration::from_secs(5);
/// How often a long-running device checks whether its fallback key is due.
const FALLBACK_CHECK: Duration = Duration::from_secs(3600);
const MAILBOX_POLL: Duration = Duration::from_secs(15);
/// A replaced mailbox is still read this long (contacts learn the new one
/// meanwhile), then closed at the relay so late deposits fail loudly.
pub(crate) const RETIRED_MAILBOX_GRACE_MS: u64 = 24 * 3600 * 1000;
const OUTBOX_BATCH: u32 = 200;
const BACKOFF_BASE_MS: u64 = 2_000;
const BACKOFF_MAX_MS: u64 = 5 * 60_000;
/// After a failed direct attempt, a device with mailboxes gets its messages
/// through them for this long.
const UNREACHABLE_MS: u64 = 5 * 60_000;
/// Inbound connections served at once; more are dropped right away.
const MAX_INBOUND_CONNS: usize = 32;
/// Per inbound connection: burst / sustained envelopes per second.
const INBOUND_BURST: u32 = 200;
const INBOUND_PER_SEC: f64 = 20.0;

/// Why an inbound item was not accepted.
enum Reject {
    /// Refused for good (unknown sender, bad ciphertext...): the sender should give up.
    Invalid(String),
    /// Our side failed (e.g. storage): do NOT ack, so it is delivered again later.
    Internal(BoxError),
}

impl From<CoreError> for Reject {
    fn from(e: CoreError) -> Self {
        Reject::Internal(Box::new(e))
    }
}

// ---------------------------------------------------------------- shared inbound logic

/// Decrypts, authorizes and stores one sealed message. Returns `true` if it was
/// a new user-visible message (control messages and duplicates count as `false`).
async fn accept_sealed(inner: &Arc<Inner>, sealed: Sealed) -> Result<bool, Reject> {
    let i = inner.clone();
    let opened = inner
        .db_core(move |s| s.atomic(|s| e2ee::open(s, &i, &sealed, now_ms())))
        .await?;
    match opened {
        Err(why) => Err(Reject::Invalid(why)),
        Ok(Opened::Duplicate) => Ok(false),
        Ok(Opened::Accepted {
            events,
            new_text,
            rotate,
        }) => {
            let joined = events.iter().any(|e| matches!(e, Event::GroupJoined { .. }));
            for e in events {
                inner.emit(e);
            }
            if joined {
                // A group with direct connections: start our onion service.
                let i = inner.clone();
                tokio::spawn(async move {
                    if let Err(e) = i.apply_group_transport().await {
                        i.emit(Event::Warning(format!("cannot start the group's onion service: {e}")));
                    }
                });
            }
            if rotate {
                // Detached: rotating restarts the listener this message may have come through.
                let i = inner.clone();
                tokio::spawn(async move {
                    if let Err(e) = i.rotate_routes().await
                        && !matches!(e, CoreError::NoRoute)
                    {
                        i.emit(Event::Warning(format!("route rotation failed: {e}")));
                    }
                });
            }
            // Routes may have changed, or a reply was queued: flush the outbox now.
            inner.outbox_wake.notify_one();
            Ok(new_text)
        }
    }
}

// ---------------------------------------------------------------- inbound: direct

pub(crate) async fn accept_loop(inner: Arc<Inner>, listener: Box<dyn Listener>) {
    // Connection tasks live in this JoinSet, so aborting the loop (pause) also
    // tears down every open connection.
    let mut conns = JoinSet::new();
    let slots = Arc::new(Semaphore::new(MAX_INBOUND_CONNS));
    loop {
        while conns.try_join_next().is_some() {}
        match listener.accept().await {
            Ok(stream) => {
                // Over the limit: drop the connection (the sender retries later).
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    tracing::debug!("too many inbound connections; dropping one");
                    continue;
                };
                let inner = inner.clone();
                conns.spawn(async move {
                    let _slot = slot;
                    if let Err(e) = handle_inbound(&inner, stream).await {
                        tracing::debug!("inbound connection ended: {e}");
                    }
                });
            }
            Err(e) => {
                tracing::warn!("accept failed: {e}");
                sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

async fn refuse(s: &mut BoxStream, r: Reject) -> NetResult<()> {
    let reason = match r {
        Reject::Invalid(why) => why,
        Reject::Internal(e) => {
            tracing::warn!("internal error handling inbound message: {e}");
            "temporary failure".to_owned()
        }
    };
    let _ = write_frame(s, &Frame::Error { reason: reason.clone() }).await;
    Err(reason.into())
}

pub(crate) async fn handle_inbound(inner: &Arc<Inner>, mut s: BoxStream) -> NetResult<()> {
    let first = timeout(HELLO_TIMEOUT, read_frame(&mut s)).await??;
    let Some(Frame::Hello { version }) = first else {
        return refuse(&mut s, Reject::Invalid("expected hello".into())).await;
    };
    if version != PROTOCOL_VERSION {
        return refuse(&mut s, Reject::Invalid("unsupported protocol version".into())).await;
    }
    let mut rate = TokenBucket::new(INBOUND_BURST, INBOUND_PER_SEC, std::time::Instant::now());
    loop {
        let frame = match timeout(IDLE_TIMEOUT, read_frame(&mut s)).await {
            Err(_) => return Ok(()), // idle
            Ok(r) => r?,
        };
        let Some(frame) = frame else { return Ok(()) };
        if !rate.allow(std::time::Instant::now()) {
            return refuse(&mut s, Reject::Invalid("rate limited".into())).await;
        }
        let Frame::Envelope { envelope } = frame else {
            return refuse(&mut s, Reject::Invalid("unexpected frame".into())).await;
        };
        // Without opening it there is no message id to answer with: a sender
        // that produces undecryptable envelopes is broken or hostile.
        let Some(sealed) = e2ee::unseal(inner, &envelope) else {
            return refuse(&mut s, Reject::Invalid("cannot open envelope".into())).await;
        };
        let message_id = sealed.message_id;
        match accept_sealed(inner, sealed).await {
            // Ack only after the message is durably stored (duplicates are acked too).
            Ok(_) => write_frame(&mut s, &Frame::Ack { message_id }).await?,
            Err(Reject::Invalid(reason)) => {
                tracing::debug!("rejected message: {reason}");
                write_frame(&mut s, &Frame::Reject { message_id, reason }).await?
            }
            Err(r) => return refuse(&mut s, r).await,
        }
    }
}

// ---------------------------------------------------------------- inbound: relay mailboxes

pub(crate) async fn mailbox_loop(inner: Arc<Inner>) {
    if inner.persona {
        // Personas fetch on a schedule of their own (docs/GROUPS.md §3).
        tokio::select! {
            _ = inner.mailbox_wake.notified() => {}
            _ = sleep(crate::persona::first_fetch_delay()) => {}
        }
    }
    loop {
        run_mailboxes_once(&inner).await;
        let wait = if inner.persona {
            let focused = inner.focus_until.load(std::sync::atomic::Ordering::Relaxed) > now_ms();
            crate::persona::fetch_interval(focused)
        } else {
            MAILBOX_POLL
        };
        tokio::select! {
            _ = inner.mailbox_wake.notified() => {}
            _ = sleep(wait) => {}
        }
    }
}

/// Drains every mailbox once. Returns the number of new messages. A persona
/// then counts its group's open votes.
pub(crate) async fn run_mailboxes_once(inner: &Arc<Inner>) -> usize {
    let n = drain_all(inner).await;
    if inner.persona {
        let i = inner.clone();
        let counted = inner
            .db_core(move |s| {
                let mut events = Vec::new();
                s.atomic(|s| crate::group_votes::tick(s, &i, &mut events))?;
                s.atomic(|s| crate::group_ops::report_gaps(s, &mut events))?;
                Ok(events)
            })
            .await;
        match counted {
            Ok(events) => events.into_iter().for_each(|e| inner.emit(e)),
            Err(e) => tracing::debug!("counting votes failed: {e}"),
        }
    }
    n
}

async fn drain_all(inner: &Arc<Inner>) -> usize {
    let _exclusive = inner.mailbox_run.lock().await;
    let boxes = inner.my_mailboxes.lock().unwrap().clone();
    let mut total = 0;
    // A private relay that refused us waits for a new code (no guessing).
    let refused_relays: HashSet<String> = inner
        .relay_access
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, (_, r))| *r)
        .map(|(a, _)| a.clone())
        .collect();
    for mb in boxes.into_iter().filter(|m| !refused_relays.contains(&m.relay_address)) {
        let mut result = drain_mailbox(inner, &mb).await;
        if result.is_ok()
            && mb
                .retired_at_ms
                .is_some_and(|t| now_ms().saturating_sub(t) > RETIRED_MAILBOX_GRACE_MS)
        {
            result = close_retired(inner, &mb).await.map(|_| 0);
        }
        let reachable = result.is_ok();
        match result {
            Ok(n) => total += n,
            Err(e) => tracing::debug!("mailbox on {} failed: {e}", mb.relay_address),
        }
        let changed = inner
            .relay_status
            .lock()
            .unwrap()
            .insert(mb.relay_address.clone(), reachable)
            != Some(reachable);
        if changed {
            inner.emit(Event::RelayStatus {
                relay: mb.relay_address.clone(),
                reachable,
            });
        }
    }
    total
}

async fn request(s: &mut BoxStream, frame: &Frame) -> NetResult<Frame> {
    write_frame(s, frame).await?;
    match timeout(REPLY_TIMEOUT, read_frame(s)).await?? {
        Some(Frame::Error { reason }) => Err(format!("relay refused: {reason}").into()),
        Some(f) => Ok(f),
        None => Err("relay closed the connection".into()),
    }
}

/// The Tor circuit lane for fetching, acking and closing one of our mailboxes:
/// one per mailbox, so a relay cannot link our mailboxes to each other (e.g. a
/// retired one to its replacement) or to the deposits we make.
fn fetch_lane(mb: &MyMailbox) -> Lane {
    Lane::new("fetch", &[mb.relay_address.as_bytes(), &mb.mailbox_id])
}

/// The lane for depositing into a contact's mailbox: one per target mailbox,
/// so a relay cannot tell that deposits to two mailboxes (two contacts) come
/// from the same sender, or from the owner of a mailbox it also serves.
fn deposit_lane(mb: &ContactMailbox) -> Lane {
    Lane::new("deposit", &[mb.relay_address.as_bytes(), &mb.mailbox_id])
}

/// Why registering a mailbox failed.
pub(crate) enum RegisterError {
    /// The relay is private and refused our access code (or we have none).
    Refused,
    Other(String),
}

fn refused(e: &BoxError) -> bool {
    e.to_string().contains(sealtor_proto::ACCESS_REFUSED)
}

/// Connects to one of our mailboxes' relay over the mailbox's own circuit,
/// showing our access code first if we have one for that relay. A refusal
/// is remembered (no more tries until a new code) and reported.
async fn connect_fetch(inner: &Arc<Inner>, mb: &MyMailbox) -> NetResult<BoxStream> {
    let mut s = timeout(
        CONNECT_TIMEOUT,
        inner.transport.connect(&mb.relay_address, fetch_lane(mb)),
    )
    .await??;
    let code = inner
        .relay_access
        .lock()
        .unwrap()
        .get(&mb.relay_address)
        .and_then(|(c, _)| *c);
    if let Some(code) = code {
        match request(&mut s, &Frame::Access { code }).await {
            Ok(Frame::AccessOk) => {}
            Ok(_) => return Err("unexpected reply to access".into()),
            Err(e) => {
                if refused(&e) {
                    note_refused(inner, &mb.relay_address, true).await;
                }
                return Err(e);
            }
        }
    }
    Ok(s)
}

async fn note_refused(inner: &Arc<Inner>, relay: &str, had_code: bool) {
    let first = {
        let mut map = inner.relay_access.lock().unwrap();
        let entry = map.entry(relay.to_owned()).or_insert((None, false));
        !std::mem::replace(&mut entry.1, true)
    };
    let r = relay.to_owned();
    let _ = inner.db(move |s| s.set_relay_refused(&r, true)).await;
    if first {
        inner.emit(Event::RelayAccessRefused {
            relay: relay.to_owned(),
            had_code,
        });
    }
}

/// Registers a mailbox now and says whether the relay let us.
pub(crate) async fn register_now(inner: &Arc<Inner>, mb: &MyMailbox) -> Result<(), RegisterError> {
    let go = async {
        let mut s = connect_fetch(inner, mb).await?;
        let fetch = Frame::MailboxFetch {
            secret: mb.fetch_secret,
            max: 1,
        };
        request(&mut s, &fetch).await.map(|_| ())
    };
    match go.await {
        Ok(()) => Ok(()),
        Err(e) if refused(&e) => Err(RegisterError::Refused),
        Err(e) => Err(RegisterError::Other(e.to_string())),
    }
}

async fn drain_mailbox(inner: &Arc<Inner>, mb: &MyMailbox) -> NetResult<usize> {
    let mut s = connect_fetch(inner, mb).await?;
    let mut new = 0;
    loop {
        let fetch = Frame::MailboxFetch {
            secret: mb.fetch_secret,
            max: MAX_FETCH_ITEMS,
        };
        let reply = match request(&mut s, &fetch).await {
            Err(e) if refused(&e) => {
                // A private relay, and we showed no code.
                note_refused(inner, &mb.relay_address, false).await;
                return Err(e);
            }
            r => r?,
        };
        let Frame::MailboxItems { items } = reply else {
            return Err("unexpected reply to fetch".into());
        };
        let Some(last_seq) = items.last().map(|i| i.seq) else {
            return Ok(new);
        };
        for item in items {
            match process_relay_blob(inner, &item.blob).await {
                Ok(true) => new += 1,
                Ok(false) => {} // duplicate
                Err(Reject::Invalid(why)) => tracing::debug!("dropping invalid mailbox item: {why}"),
                // Stop before acking: the relay keeps the batch and we retry next round.
                Err(Reject::Internal(e)) => return Err(e),
            }
        }
        let ack = Frame::MailboxAck {
            secret: mb.fetch_secret,
            up_to_seq: last_seq,
        };
        if request(&mut s, &ack).await? != Frame::MailboxAckOk {
            return Err("unexpected reply to ack".into());
        }
    }
}

/// Registers new mailboxes at their relays right away (a fetch registers;
/// nothing is processed or acked here), so contacts can deposit even before
/// the mailbox worker runs. Best effort, in the background.
pub(crate) fn register_mailboxes(inner: &Arc<Inner>, boxes: Vec<MyMailbox>) {
    for mb in boxes {
        let inner = inner.clone();
        tokio::spawn(async move {
            match register_now(&inner, &mb).await {
                Err(RegisterError::Refused) => note_refused(&inner, &mb.relay_address, false).await,
                Err(RegisterError::Other(e)) => {
                    tracing::debug!("registering mailbox on {} failed: {e}", mb.relay_address)
                }
                Ok(()) => {}
            }
        });
    }
}

/// Closes retired mailboxes whose grace period is over (after a final drain).
async fn close_retired(inner: &Arc<Inner>, mb: &MyMailbox) -> NetResult<()> {
    let mut s = connect_fetch(inner, mb).await?;
    let close = Frame::MailboxClose {
        secret: mb.fetch_secret,
    };
    if request(&mut s, &close).await? != Frame::MailboxClosed {
        return Err("unexpected reply to close".into());
    }
    let id = mb.mailbox_id;
    let all = inner
        .db(move |s| {
            s.delete_my_mailbox(&id)?;
            s.my_mailboxes()
        })
        .await?;
    *inner.my_mailboxes.lock().unwrap() = all;
    Ok(())
}

async fn process_relay_blob(inner: &Arc<Inner>, blob: &[u8]) -> Result<bool, Reject> {
    let Some(sealed) = e2ee::unseal(inner, blob) else {
        return Err(Reject::Invalid("cannot open envelope".into()));
    };
    accept_sealed(inner, sealed).await
}

// ---------------------------------------------------------------- outbound

pub(crate) async fn outbox_loop(inner: Arc<Inner>) {
    let mut next_rotation_check = tokio::time::Instant::now() + FALLBACK_CHECK;
    loop {
        if tokio::time::Instant::now() >= next_rotation_check {
            next_rotation_check += FALLBACK_CHECK;
            if let Err(e) = inner.rotate_fallback(false).await {
                inner.emit(Event::Warning(format!("fallback key rotation: {e}")));
            }
        }
        if let Err(e) = run_outbox_once(&inner).await {
            inner.emit(Event::Warning(format!("outbox: {e}")));
        }
        tokio::select! {
            _ = inner.outbox_wake.notified() => {}
            _ = sleep(OUTBOX_POLL) => {}
        }
    }
}

pub(crate) async fn run_outbox_once(inner: &Arc<Inner>) -> NetResult<()> {
    let _exclusive = inner.outbox_run.lock().await;
    let due = inner.db(|db| db.due_outbox(now_ms(), OUTBOX_BATCH)).await?;
    if due.is_empty() {
        return Ok(());
    }
    let mut batches: HashMap<[u8; 16], Vec<OutboxItem>> = HashMap::new();
    for item in due {
        batches.entry(item.target_device).or_default().push(item);
    }
    // Deliver to devices concurrently so one unreachable peer doesn't stall the rest.
    let mut set = JoinSet::new();
    for (device, items) in batches {
        let inner = inner.clone();
        set.spawn(async move { deliver_batch(&inner, device, items).await });
    }
    while set.join_next().await.is_some() {}
    Ok(())
}

/// One message ready to go to one device.
struct Outgoing {
    message_id: Uuid,
    kind: MessageKind,
    attempts: u32,
    /// Wrapped in a new sealed-sender envelope for every send.
    ready: e2ee::Ready,
}

/// Encrypts whatever is not encrypted yet (once per message and device; retries
/// reuse the cached ciphertext so the ratchet never runs ahead of the receiver).
async fn seal_batch(inner: &Arc<Inner>, items: Vec<OutboxItem>) -> Result<Vec<Outgoing>, CoreError> {
    let i = inner.clone();
    inner
        .db_core(move |s| {
            items
                .into_iter()
                .map(|item| {
                    let ready = e2ee::prepare(s, &i, &item, now_ms())?;
                    Ok(Outgoing {
                        message_id: item.message.message_id,
                        kind: item.message.kind,
                        attempts: item.attempts,
                        ready,
                    })
                })
                .collect()
        })
        .await
}

async fn deliver_batch(inner: &Arc<Inner>, device: [u8; 16], items: Vec<OutboxItem>) {
    let (address, mailboxes) = (items[0].address.clone(), items[0].mailboxes.clone());
    // Copies for our own devices are not "delivered to the recipient".
    let own_device = items[0].own_device;
    let first_try = items.iter().all(|i| i.attempts == 0);
    let ids: Vec<(Uuid, u32)> = items.iter().map(|i| (i.message.message_id, i.attempts)).collect();
    let batch = match seal_batch(inner, items).await {
        Ok(b) => b,
        Err(e) => {
            if first_try {
                inner.emit(Event::Warning(format!(
                    "cannot encrypt for device {}: {e}",
                    short_hex(&device)
                )));
            }
            for (id, attempts) in ids {
                backoff(inner, device, id, attempts).await;
            }
            return;
        }
    };
    let kinds: HashMap<Uuid, MessageKind> = batch.iter().map(|o| (o.message_id, o.kind)).collect();
    let visible = |id: &Uuid| !own_device && matches!(kinds.get(id), Some(MessageKind::Text | MessageKind::File));
    let mut done: HashSet<Uuid> = HashSet::new();

    // Fast path first (a live QUIC session, see `fast`), then onion direct.
    let mut answered = None;
    if let Some(conn) = inner.fast.connection(&device) {
        match conn.open_stream().await {
            Ok(s) => match exchange(s, &batch).await {
                Ok(outcome) => answered = Some(outcome),
                Err(e) => tracing::debug!("fast path to {} failed: {e}", short_hex(&device)),
            },
            Err(e) => tracing::debug!("fast path to {} failed: {e}", short_hex(&device)),
        }
    }
    // A device we just failed to reach is sent to through its relays for a
    // while, instead of waiting for every message to time out (GROUPS.md §8.1).
    let skip_direct = !mailboxes.is_empty()
        && inner
            .unreachable
            .lock()
            .unwrap()
            .get(&device)
            .is_some_and(|t| now_ms().saturating_sub(*t) < UNREACHABLE_MS);
    if answered.is_none()
        && !skip_direct
        && let Some(address) = &address
    {
        match try_direct(inner, address, &batch).await {
            Ok(outcome) => {
                inner.unreachable.lock().unwrap().remove(&device);
                answered = Some(outcome)
            }
            Err(e) => {
                inner.unreachable.lock().unwrap().insert(device, now_ms());
                tracing::debug!("direct delivery to {} failed: {e}", short_hex(&device))
            }
        }
    }
    if let Some(outcome) = answered {
        for (message_id, rejected) in outcome {
            let r = if let Some(reason) = rejected {
                if visible(&message_id) {
                    inner.emit(Event::Warning(format!(
                        "device {} refused message {}: {reason}",
                        short_hex(&device),
                        &message_id.to_string()[..8]
                    )));
                }
                inner.db(move |db| db.mark_rejected(&message_id, &device)).await
            } else {
                let r = inner.db(move |db| db.mark_delivered(&message_id, &device)).await;
                if r.is_ok() && visible(&message_id) {
                    inner.emit(Event::MessageDelivered {
                        message_id,
                        device: short_hex(&device),
                    });
                }
                r
            };
            match r {
                Ok(()) => {
                    done.insert(message_id);
                }
                Err(e) => inner.emit(Event::Warning(format!("outbox bookkeeping: {e}"))),
            }
        }
    }

    let pending: Vec<&Outgoing> = batch.iter().filter(|o| !done.contains(&o.message_id)).collect();
    if !pending.is_empty() && !mailboxes.is_empty() {
        for message_id in try_relays(inner, &mailboxes, &pending).await {
            if let Err(e) = inner.db(move |db| db.mark_relayed(&message_id, &device)).await {
                inner.emit(Event::Warning(format!("outbox bookkeeping: {e}")));
                continue;
            }
            if visible(&message_id) {
                inner.emit(Event::MessageRelayed {
                    message_id,
                    device: short_hex(&device),
                });
            }
            done.insert(message_id);
        }
    }

    for o in &batch {
        if !done.contains(&o.message_id) {
            backoff(inner, device, o.message_id, o.attempts).await;
        }
    }
}

async fn backoff(inner: &Arc<Inner>, device: [u8; 16], id: Uuid, attempts: u32) {
    let delay = BACKOFF_BASE_MS
        .saturating_mul(1u64 << attempts.min(16))
        .min(BACKOFF_MAX_MS);
    let next = now_ms() + delay;
    if let Err(e) = inner.db(move |db| db.mark_attempt_failed(&id, &device, next)).await {
        inner.emit(Event::Warning(format!("outbox bookkeeping: {e}")));
    }
}

/// Sends a batch on one direct connection. Returns, per answered message,
/// `None` if acked or `Some(reason)` if the peer refused it for good.
async fn try_direct(inner: &Arc<Inner>, address: &str, batch: &[Outgoing]) -> NetResult<Vec<(Uuid, Option<String>)>> {
    let s = timeout(
        CONNECT_TIMEOUT,
        inner
            .transport
            .connect(&address.to_owned(), Lane::new("direct", &[address.as_bytes()])),
    )
    .await??;
    exchange(s, batch).await
}

/// The sending side of the frame protocol on an open stream (onion or fast path).
async fn exchange(mut s: BoxStream, batch: &[Outgoing]) -> NetResult<Vec<(Uuid, Option<String>)>> {
    write_frame(
        &mut s,
        &Frame::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .await?;
    for o in batch {
        let envelope = o.ready.envelope().map_err(|e| e.to_string())?;
        let frame = Frame::Envelope { envelope };
        write_frame(&mut s, &frame).await?;
    }
    let mut answered = Vec::new();
    while answered.len() < batch.len() {
        let (id, outcome) = match timeout(REPLY_TIMEOUT, read_frame(&mut s)).await?? {
            Some(Frame::Ack { message_id }) => (message_id, None),
            Some(Frame::Reject { message_id, reason }) => (message_id, Some(reason)),
            Some(Frame::Error { reason }) => return Err(format!("peer refused: {reason}").into()),
            Some(_) => return Err("unexpected frame".into()),
            None => break,
        };
        if batch.iter().any(|o| o.message_id == id) {
            answered.push((id, outcome));
        }
    }
    Ok(answered)
}

/// Deposits the messages into every mailbox of the device (redundancy; the
/// receiver de-duplicates). Returns the ids stored by at least one relay.
async fn try_relays(inner: &Arc<Inner>, mailboxes: &[ContactMailbox], msgs: &[&Outgoing]) -> HashSet<Uuid> {
    let mut stored = HashSet::new();
    for mb in mailboxes {
        match put_all(inner, mb, msgs).await {
            Ok(ids) => stored.extend(ids),
            Err(e) => tracing::debug!("relay {} failed: {e}", mb.relay_address),
        }
    }
    stored
}

async fn put_all(inner: &Arc<Inner>, mb: &ContactMailbox, msgs: &[&Outgoing]) -> NetResult<Vec<Uuid>> {
    let lane = if inner.persona {
        crate::persona::deposit_lane(&inner.me().account_id, &mb.relay_address)
    } else {
        deposit_lane(mb)
    };
    let mut s = timeout(CONNECT_TIMEOUT, inner.transport.connect(&mb.relay_address, lane)).await??;
    let mut ok = Vec::new();
    for o in msgs {
        // A fresh envelope per mailbox: relays that compare what they hold
        // cannot tell that two mailboxes received the same message.
        let blob = o.ready.envelope().map_err(|e| e.to_string())?;
        let put = Frame::MailboxPut {
            mailbox_id: mb.mailbox_id,
            blob,
        };
        write_frame(&mut s, &put).await?;
        match timeout(REPLY_TIMEOUT, read_frame(&mut s)).await?? {
            Some(Frame::MailboxPutOk) => ok.push(o.message_id),
            // e.g. mailbox full or not registered yet: this message and the
            // ones after it stay queued for retry, so none overtakes it.
            Some(Frame::Error { reason }) => {
                tracing::debug!("relay rejected a message: {reason}");
                break;
            }
            _ => return Err("unexpected reply to put".into()),
        }
    }
    Ok(ok)
}
