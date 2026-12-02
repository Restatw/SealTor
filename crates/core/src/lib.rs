//! SealTor client core.
//!
//! This crate is the single place where client logic lives. Every front end
//! (CLI now; Tauri desktop, Android/iOS via UniFFI later) is a thin shell that:
//! 1. calls [`Core::init`] once, then [`Core::open`],
//! 2. drives the lifecycle with [`Core::start`] / [`Core::pause`] / [`Core::resume`],
//! 3. issues commands (`send`, `add_contact`, ...) and renders [`Event`]s.
//!
//! The core never prints, never reads stdin and never picks paths on its own.

mod e2ee;
mod fast;
mod files;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
pub mod group;
mod group_ops;
mod group_votes;
mod hlc;
mod invite;
mod keyfile;
mod net;
mod payload;
mod persona;
pub mod vote;

pub use fast::{FastOption, FastOverride, FastSession, FastSettings, FastState};
pub use files::{CHUNK_SIZE, MAX_FILE_BYTES, clean_name};
pub use group::Transport as GroupTransport;
pub use group_ops::{GroupAction, GroupInfo, GroupState, MemberInfo};
pub use group_votes::{MotionRequest, MotionView, ProposalInfo};
pub use invite::{INVITE_TTL_MS, Invite, InviteError, LINK_TTL_MS, LinkRequest};
pub use persona::{MAX_LABEL_CHARS, PERSONA_DEVICE_NAME, PERSONAS_DIR, PersonaInfo, PersonaOpen};
pub use sealtor_crypto::kdf::KdfParams;
pub use sealtor_storage::{Contact, FileStatus, MessageKind, MessageState, MyMailbox, StoredMessage};

use hlc::Hlc;
use keyfile::{KDF_FILE, KDF_FILE_NEW, KeyFile};
use payload::{Content, Link};
use rand_core::RngCore;
use sealtor_crypto::{AccountKey, DeviceBundle, DeviceCert, DeviceKey, DeviceList, OlmAccount};
use sealtor_storage::{ContactDevice, DbKey, FileMeta, LocalIdentity, StorageError, Store, StoredFile};
use sealtor_transport::Transport;
use serde::{Deserialize, Serialize};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const DB_FILE: &str = "sealtor.db";

/// How often the Olm fallback key is replaced. A replaced key still opens
/// sessions for one more period (invites are valid 7 days), then it is erased.
pub const FALLBACK_ROTATION_MS: u64 = 7 * 24 * 3600 * 1000;

/// Longest text message (fits the largest padded envelope with room to spare).
pub const MAX_TEXT_BYTES: usize = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Invite(#[from] InviteError),
    #[error("crypto: {0}")]
    Crypto(#[from] sealtor_crypto::CryptoError),
    #[error("encoding: {0}")]
    Codec(#[from] postcard::Error),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("not initialized; run `init` first")]
    NotInitialized,
    #[error("unknown contact: {0}")]
    UnknownContact(String),
    #[error("contact {0} has no known devices")]
    NoDevices(String),
    #[error("that invite is your own account")]
    SelfInvite,
    #[error("contact device has no encryption keys (added before M4?); re-add it with a new invite")]
    NoKeys,
    #[error("nobody could reach you with an invite now: start networking or add a relay first")]
    NoRoute,
    #[error("address rotation needs full mode (mobile devices have no address)")]
    NoAddress,
    #[error("only the primary device (the one that created the account) can do this")]
    NotPrimary,
    #[error("only a fresh device (no contacts, not linked) can be linked to an account")]
    NotFresh,
    #[error("that device is already part of this account")]
    AlreadyLinked,
    #[error("unknown device: {0}")]
    UnknownDevice(String),
    #[error("message too long (max {MAX_TEXT_BYTES} bytes)")]
    TooLong,
    #[error("file too large (max {} MiB)", MAX_FILE_BYTES / (1024 * 1024))]
    FileTooLarge,
    #[error("no such file")]
    NoSuchFile,
    #[error("the file has not fully arrived yet")]
    FileIncomplete,
    #[error("the file arrived damaged (it does not match its hash)")]
    FileCorrupt,
    #[error("the data directory is in use by another SealTor process (a daemon or another window)")]
    Busy,
    #[error("the fast path is off for this contact (or no path it allows is available yet)")]
    FastOff,
    #[error("turn on the fast path and the {0} option globally first")]
    FastNotGlobal(&'static str),
    #[error("no address for the fast path (no private network interface?)")]
    FastNoAddress,
    #[error("that recovery phrase belongs to another account")]
    WrongAccount,
    #[error("a persona name has 1–{MAX_LABEL_CHARS} characters and no control characters")]
    BadLabel,
    #[error("there is already a persona called {0}")]
    LabelTaken(String),
    #[error("no such persona: {0}")]
    UnknownPersona(String),
    #[error("only the main account has personas")]
    PersonaNotMain,
    #[error("personas never use the fast path: it would show your network address to the other side")]
    PersonaNoFast,
    #[error("groups live in personas: make one first (/persona new)")]
    GroupNeedsPersona,
    #[error("this persona has no group")]
    NoGroup,
    #[error("this persona already has a group (one group per persona)")]
    GroupExists,
    #[error("still waiting for an admin to let you in")]
    GroupJoining,
    #[error("you left this group")]
    GroupLeft,
    #[error("only admins can do that")]
    NotGroupAdmin,
    #[error("only the device this persona was made on can sign for the group (invites, admin actions, leaving)")]
    GroupNotPrimary,
    #[error("no member called {0}")]
    UnknownMember(String),
    #[error("a name has 1–32 characters (a group name 1–64), no control characters and no surrounding spaces")]
    BadGroupName,
    #[error("an admin muted you for now")]
    GroupMuted,
    #[error("an admin suspended you from this group")]
    GroupSuspended,
    #[error("this group uses Tor only: without your onion service nobody can reach you")]
    GroupNeedsDirect,
    #[error("relay {0} refused the access code (or needs one): check it with its operator")]
    AccessRefused(String),
    #[error("not an access code (sealtor-relay-code1:…)")]
    BadAccessCode,
    #[error("files in this group are limited to {0} MiB")]
    GroupFileTooLarge(u8),
    #[error("you have an open proposal already; wait until it is counted")]
    ProposalOpen,
    #[error("no proposal {0} (see /group proposals)")]
    UnknownProposal(String),
    #[error("voting on that proposal is over")]
    VoteClosed,
    #[error("you cannot veto it: only members who joined before the proposer can, and not about themselves")]
    CannotVeto,
    #[error("you cannot vote on it: you joined too recently")]
    CannotVote,
    #[error("you voted yes on proposal {0}, which conflicts with this one")]
    ConflictingVote(String),
    #[error(transparent)]
    Group(#[from] group::GroupError),
    #[error("internal: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, CoreError>;

/// How the core participates in the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    /// Desktop / Android foreground service: runs an inbound listener (onion service).
    Full,
    /// iOS / battery saving: no inbound listener; receives via relay mailboxes (M3).
    Mobile,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Event {
    Listening {
        address: String,
    },
    MessageReceived {
        from: String,
        message_id: Uuid,
        body: String,
        sent_at_ms: u64,
    },
    MessageDelivered {
        message_id: Uuid,
        device: String,
    },
    /// Recipient device was unreachable; the message now waits in its relay mailbox.
    MessageRelayed {
        message_id: Uuid,
        device: String,
    },
    /// Connectivity to a relay changed (reported on transitions only, not every poll).
    RelayStatus {
        relay: String,
        reachable: bool,
    },
    ContactAutoAdded {
        name: String,
    },
    /// One of our other devices sent a message (its copy reached us).
    SentFromOtherDevice {
        to: String,
        message_id: Uuid,
        body: String,
        sent_at_ms: u64,
    },
    /// A contact added on one of our other devices.
    ContactSynced {
        name: String,
    },
    /// A contact removed on one of our other devices.
    ContactRemoved {
        name: String,
    },
    /// A contact sent a file. Its data may still be arriving: see
    /// [`Event::FileComplete`] and [`Core::files`].
    FileReceived {
        from: String,
        message_id: Uuid,
        name: String,
        size: u64,
        sent_at_ms: u64,
    },
    /// One of our other devices sent a file (its copy reached us).
    FileSentFromOtherDevice {
        to: String,
        message_id: Uuid,
        name: String,
        size: u64,
        sent_at_ms: u64,
    },
    /// Every chunk of a received file arrived: `ok` if it matches its hash.
    FileComplete {
        message_id: Uuid,
        ok: bool,
    },
    /// This device joined the account (hex id) after its link code was entered
    /// on the primary device.
    Linked {
        account: String,
    },
    Warning(String),
    /// Another of our devices made a persona, and it was added here. It still
    /// has to be opened, and linked into the persona's account by its creator.
    PersonaAdded {
        id: String,
        label: String,
    },
    /// A device that added one of our personas sent a link code for it; take
    /// it with [`Core::take_persona_link_codes`].
    PersonaLinkRequested {
        id: String,
    },
    /// A persona was deleted on another device: close it, then call
    /// [`Core::forget_persona`].
    PersonaRemoved {
        id: String,
        label: String,
    },
    /// A message to our group (personas only).
    GroupMessage {
        from: String,
        message_id: Uuid,
        body: String,
        sent_at_ms: u64,
    },
    /// The group's roster changed.
    GroupUpdated {
        changes: Vec<group::Change>,
    },
    /// Someone used a manual invite and waits for an admin.
    GroupJoinRequest {
        name: String,
    },
    /// An admin let us into the group.
    GroupJoined {
        group: String,
    },
    /// A member sent the group a file (its data may still be arriving).
    GroupFileReceived {
        from: String,
        message_id: Uuid,
        name: String,
        size: u64,
        sent_at_ms: u64,
    },
    /// A member started a new group and invites us; join it with
    /// [`Core::join_group`] (from a new persona).
    GroupOffer {
        from: String,
        group: String,
        code: String,
    },
    /// Messages from a member's device stayed missing (lost on the way).
    GroupGap {
        from: String,
        missing: u64,
    },
    /// A member proposed a change; vote with [`Core::group_vote`].
    GroupProposed {
        proposal: ProposalInfo,
    },
    /// A member voted yes on a proposal, or vetoed it.
    GroupBallot {
        id: String,
        voter: String,
        veto: bool,
    },
    /// A proposal was counted and did not pass (a passed one changes the roster).
    GroupProposalClosed {
        id: String,
        passed: bool,
    },
    /// A private relay refused our access code (or we have none for it): its
    /// mailboxes wait until [`Core::set_relay_code`] gives a new one.
    RelayAccessRefused {
        relay: String,
        had_code: bool,
    },
    /// A fast path to a contact opened, closed, was declined or failed.
    FastPath {
        contact: String,
        state: FastState,
    },
}

/// One device of our account, as shown by [`Core::devices`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnDevice {
    pub device_id: String,
    pub name: String,
    pub this_device: bool,
    /// Has a direct address or a mailbox we can reach it through.
    pub reachable: bool,
}

/// A file in a conversation, sent or received.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    /// The message that carries it; also how to refer to it ([`Core::file_data`]).
    pub message_id: Uuid,
    pub name: String,
    pub size: u64,
    /// Chunks here so far, out of `chunks`.
    pub received: u32,
    pub chunks: u32,
    pub status: FileStatus,
    pub outgoing: bool,
    pub sent_at_ms: u64,
    /// Delivery state of the message (for files we sent).
    pub state: MessageState,
}

impl FileInfo {
    fn new(m: &StoredMessage, f: &StoredFile) -> Option<Self> {
        let meta = f.meta.as_ref()?;
        Some(Self {
            message_id: m.message_id,
            name: meta.name.clone(),
            size: meta.size,
            received: f.received.min(meta.chunks),
            chunks: meta.chunks,
            status: f.status,
            outgoing: m.outgoing,
            sent_at_ms: m.sent_at_ms,
            state: m.state,
        })
    }
}

/// What unlocks the local database.
pub enum DbSecret {
    /// User passphrase; stretched with Argon2id using the parameters in `sealtor.kdf`.
    Passphrase(Zeroizing<String>),
    /// 32-byte key held by a platform key store (Android Keystore, iOS Keychain, ...).
    RawKey(Zeroizing<[u8; 32]>),
}

impl DbSecret {
    pub fn passphrase(p: impl Into<String>) -> Self {
        Self::Passphrase(Zeroizing::new(p.into()))
    }
}

pub struct CoreConfig {
    pub data_dir: PathBuf,
    pub secret: DbSecret,
    pub transport: Arc<dyn Transport>,
    pub mode: Mode,
}

fn new_mailbox(relay_address: &str) -> MyMailbox {
    let mut fetch_secret = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut fetch_secret);
    MyMailbox {
        relay_address: relay_address.trim().to_owned(),
        mailbox_id: sealtor_proto::mailbox_id_for(&fetch_secret),
        fetch_secret,
        retired_at_ms: None,
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn short_hex(id: &[u8; 16]) -> String {
    hex::encode(&id[..4])
}

/// Who this device is. Replaced as a whole when a fresh device is linked to an account.
pub(crate) struct Identity {
    pub account_id: [u8; 16],
    pub device_id: [u8; 16],
    pub cert: DeviceCert,
    /// Our signed public E2EE keys (sent in invites and introductions).
    pub bundle: DeviceBundle,
    /// Holds the account key: may link and revoke devices.
    pub primary: bool,
}

pub(crate) struct Inner {
    pub data_dir: PathBuf,
    pub db: Arc<Mutex<Store>>,
    pub hlc: Mutex<Hlc>,
    pub transport: Arc<dyn Transport>,
    pub mode: Mode,
    /// A persona (docs/GROUPS.md §3): relay mailboxes only, no fast path,
    /// its own circuits and schedule, coarse time.
    pub persona: bool,
    me: RwLock<Arc<Identity>>,
    /// This device's signing key; also opens sealed-sender envelopes.
    pub device_key: DeviceKey,
    /// Seed of this device's onion service identity (fixed .onion address
    /// until rotated).
    pub service_key: Mutex<Zeroizing<[u8; 32]>>,
    /// The inbound listener task, while running (Full mode).
    pub listener: Mutex<Option<JoinHandle<()>>>,
    pub events: mpsc::UnboundedSender<Event>,
    pub address: Mutex<Option<String>>,
    pub my_mailboxes: Mutex<Vec<MyMailbox>>,
    pub outbox_wake: Notify,
    pub mailbox_wake: Notify,
    /// Background workers and `fetch_once` may overlap; these keep each kind of
    /// run exclusive so nothing is sent or processed twice concurrently.
    pub outbox_run: tokio::sync::Mutex<()>,
    pub mailbox_run: tokio::sync::Mutex<()>,
    /// Last known reachability per relay; `RelayStatus` fires only on changes.
    pub relay_status: Mutex<std::collections::HashMap<String, bool>>,
    /// Fast path sessions and negotiation (`fast`).
    pub fast: fast::Fast,
    /// A persona fetches often until then (ms; its group is on screen).
    pub focus_until: std::sync::atomic::AtomicU64,
    /// A persona runs an onion service for its group (Mixed or Tor transport,
    /// docs/GROUPS.md §8.1); see [`Inner::listens`].
    pub persona_direct: std::sync::atomic::AtomicBool,
    /// Minutes added to the group clock (tests only).
    pub group_clock_skew: std::sync::atomic::AtomicU64,
    /// Networking was started (and not paused).
    pub started: std::sync::atomic::AtomicBool,
    /// Private relays: address → (our access code, refused us).
    pub relay_access: Mutex<std::collections::HashMap<String, (Option<sealtor_proto::AccessCode>, bool)>>,
    /// Devices we could not reach directly lately (ms): sent through their
    /// relays meanwhile.
    pub unreachable: Mutex<std::collections::HashMap<[u8; 16], u64>>,
    /// Link codes other devices sent for our personas, until taken.
    pub persona_codes: Mutex<std::collections::HashMap<[u8; 16], Vec<String>>>,
}

impl Inner {
    /// Whether this account runs an inbound onion service: full mode, or a
    /// persona whose group allows direct connections and wants them.
    pub fn listens(&self) -> bool {
        self.mode == Mode::Full || self.persona_direct.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Starts or stops a persona's onion service to match its group's
    /// transport and our own switch (docs/GROUPS.md §8.1). Only while running.
    pub fn apply_group_transport(self: &Arc<Self>) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        // Boxed: starting the listener leads back to receiving, which calls this.
        let this = self.clone();
        Box::pin(async move {
            if !this.persona {
                return Ok(());
            }
            let want = this.db(|s| Ok(group_ops::wants_onion(s.group()?.as_ref()))).await?;
            this.persona_direct.store(want, std::sync::atomic::Ordering::Relaxed);
            if !this.started.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }
            let running = this.listener.lock().unwrap().is_some();
            match (want, running) {
                (true, false) => {
                    this.start_listener().await?;
                }
                (false, true) => {
                    this.stop_listener();
                    *this.address.lock().unwrap() = None;
                    this.publish_routes(Some(None)).await?;
                }
                _ => {}
            }
            Ok(())
        })
    }

    pub fn me(&self) -> Arc<Identity> {
        self.me.read().unwrap().clone()
    }

    pub fn set_me(&self, id: Arc<Identity>) {
        *self.me.write().unwrap() = id;
    }

    /// Starts the inbound listener with the current service key and announces
    /// the address if it changed. Returns whether routes were published.
    pub async fn start_listener(self: &Arc<Self>) -> Result<bool> {
        let key = Zeroizing::new(**self.service_key.lock().unwrap());
        let listener = self.transport.listen(&key).await?;
        let addr = listener.public_address();
        *self.address.lock().unwrap() = Some(addr.clone());
        self.emit(Event::Listening { address: addr.clone() });
        let handle = tokio::spawn(net::accept_loop(self.clone(), listener));
        if let Some(old) = self.listener.lock().unwrap().replace(handle) {
            old.abort();
        }
        let (_, last_address) = self.db(|s| s.local_routes()).await?;
        if last_address.as_deref() != Some(addr.as_str()) {
            // New (or rotated) address: tell every contact, encrypted.
            self.publish_routes(Some(Some(addr))).await?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn stop_listener(&self) {
        if let Some(h) = self.listener.lock().unwrap().take() {
            h.abort();
        }
        *self.address.lock().unwrap() = None;
    }

    /// Replaces every way to reach this device: a new onion address (full
    /// mode) and a new mailbox on each relay. Remaining contacts and our other
    /// devices receive the new routes encrypted; whoever was dropped (a removed
    /// contact, a revoked device) keeps only dead ones. Old mailboxes are still
    /// read for [`net::RETIRED_MAILBOX_GRACE_MS`], then closed at the relay.
    ///
    /// Boxed: it restarts the listener task, which itself may call this.
    pub fn rotate_routes(self: &Arc<Self>) -> std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        let this = self.clone();
        Box::pin(async move {
            let fresh: Vec<MyMailbox> = this
                .my_mailboxes
                .lock()
                .unwrap()
                .iter()
                .filter(|m| m.retired_at_ms.is_none())
                .map(|m| new_mailbox(&m.relay_address))
                .collect();
            if this.mode != Mode::Full && fresh.is_empty() {
                return Err(CoreError::NoRoute);
            }
            let registering = fresh.clone();
            let all = this
                .db(move |s| {
                    s.rotate_my_mailboxes(&fresh, now_ms())?;
                    s.my_mailboxes()
                })
                .await?;
            *this.my_mailboxes.lock().unwrap() = all;
            net::register_mailboxes(&this, registering);
            let mut published = false;
            if this.listens() {
                let mut key = Zeroizing::new([0u8; 32]);
                rand_core::OsRng.fill_bytes(key.as_mut());
                let k = key.clone();
                this.db(move |s| s.set_service_key(&k)).await?;
                *this.service_key.lock().unwrap() = key;
                let running = this.listener.lock().unwrap().is_some();
                if running {
                    this.stop_listener();
                    published = this.start_listener().await?;
                }
            }
            if !published {
                this.publish_routes(None).await?;
            }
            Ok(())
        })
    }

    /// Replaces the Olm fallback key if it is older than
    /// [`FALLBACK_ROTATION_MS`] (or `force`), re-signs our bundle and introduces
    /// us again to every known device. Returns whether it rotated.
    pub async fn rotate_fallback(self: &Arc<Self>, force: bool) -> Result<bool> {
        let inner = self.clone();
        let rotated = self
            .db_core(move |s| {
                s.atomic(|s| {
                    let now = now_ms();
                    if !force && now.saturating_sub(s.fallback_rotated_ms()?) < FALLBACK_ROTATION_MS {
                        return Ok(false);
                    }
                    let mut account = OlmAccount::from_pickle(&s.olm_account()?)?;
                    let fallback = account.rotate_fallback();
                    let me = inner.me();
                    let bundle =
                        DeviceBundle::issue(&inner.device_key, me.cert.clone(), me.bundle.olm_identity, fallback);
                    s.store_fallback_rotation(&account.to_pickle()?, &bundle.to_bytes()?, now)?;
                    // Swapped under the database lock, like a link: every later
                    // seal introduces us with the new bundle.
                    inner.set_me(Arc::new(Identity {
                        account_id: me.account_id,
                        device_id: me.device_id,
                        cert: me.cert.clone(),
                        bundle,
                        primary: me.primary,
                    }));
                    Ok(true)
                })
            })
            .await?;
        if rotated {
            // Something to carry the new introductions.
            self.publish_routes(None).await?;
        }
        Ok(rotated)
    }

    /// Runs a closure against the database on a blocking thread.
    pub async fn db<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Store) -> std::result::Result<R, StorageError> + Send + 'static,
        R: Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = db.lock().map_err(|_| CoreError::Internal("db mutex poisoned".into()))?;
            f(&mut guard).map_err(CoreError::from)
        })
        .await
        .map_err(|e| CoreError::Internal(e.to_string()))?
    }

    /// Like [`Inner::db`] for closures that can fail with any core error.
    pub async fn db_core<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Store) -> Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || {
            let mut guard = db.lock().map_err(|_| CoreError::Internal("db mutex poisoned".into()))?;
            f(&mut guard)
        })
        .await
        .map_err(|e| CoreError::Internal(e.to_string()))?
    }

    pub fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    /// Records our new routes (`address`: `Some(new)` to change it, `None` to keep)
    /// with a fresh version and queues an encrypted update to every contact device.
    pub async fn publish_routes(self: &Arc<Self>, address: Option<Option<String>>) -> Result<()> {
        let inner = self.clone();
        self.db_core(move |s| {
            s.atomic(|s| {
                let now = now_ms();
                let (_, old) = s.local_routes()?;
                let addr = address.unwrap_or(old);
                let version = inner.hlc.lock().unwrap().tick(now);
                s.set_local_routes(version, addr.as_deref())?;
                for c in s.contacts()?.into_iter().chain(s.self_contact()?) {
                    let targets: Vec<[u8; 16]> = c.devices.iter().map(|d| d.device_id).collect();
                    e2ee::queue_routes(s, &inner, &c.account_id, &targets, now)?;
                }
                Ok(())
            })
        })
        .await?;
        self.outbox_wake.notify_one();
        Ok(())
    }
}

pub struct Core {
    inner: Arc<Inner>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    /// Exclusive lock on [`LOCK_FILE`], held while the core is open.
    _lock: std::fs::File,
}

/// Locked while a [`Core`] has the data directory open, so two processes
/// (say a daemon and a terminal UI) never share one database.
pub const LOCK_FILE: &str = "sealtor.lock";

fn lock_data_dir(dir: &Path) -> Result<std::fs::File> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(LOCK_FILE))?;
    match f.try_lock() {
        Ok(()) => Ok(f),
        Err(std::fs::TryLockError::WouldBlock) => Err(CoreError::Busy),
        Err(std::fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// Opens the database, handling key-file recovery and the M1 → M2 key upgrade.
fn unlock(dir: &Path, secret: &DbSecret) -> Result<Store> {
    let db_path = dir.join(DB_FILE);
    let pass = match secret {
        DbSecret::RawKey(k) => return Ok(Store::open(&db_path, DbKey::Raw(k))?),
        DbSecret::Passphrase(p) => p.as_str(),
    };
    let (cur, new) = (dir.join(KDF_FILE), dir.join(KDF_FILE_NEW));

    // A passphrase change was interrupted: the re-key may or may not have happened.
    // Never delete either file on a failed attempt — it may just be a typo.
    let pending = KeyFile::read(&new)?;
    if let Some(kf) = &pending {
        match Store::open(&db_path, DbKey::Raw(&*kf.derive(pass)?)) {
            Ok(store) => {
                std::fs::rename(&new, &cur)?;
                return Ok(store);
            }
            Err(StorageError::BadKey) => {}
            Err(e) => return Err(e.into()),
        }
    }

    match KeyFile::read(&cur)? {
        Some(kf) => {
            let store = Store::open(&db_path, DbKey::Raw(&*kf.derive(pass)?))?;
            if pending.is_some() {
                // Re-key never happened; the stale new file is useless.
                let _ = std::fs::remove_file(&new);
            }
            Ok(store)
        }
        None => {
            // M1 database: SQLCipher-internal KDF. Upgrade to Argon2id in place.
            let store = Store::open(&db_path, DbKey::LegacyPassphrase(pass))?;
            let kf = KeyFile::generate(KdfParams::default());
            let key = kf.derive(pass)?;
            kf.write_atomic(&new)?;
            store.rekey(&key)?;
            std::fs::rename(&new, &cur)?;
            Ok(store)
        }
    }
}

impl Core {
    pub fn is_initialized(data_dir: &Path) -> bool {
        data_dir.join(DB_FILE).exists()
    }

    /// Creates a new account with this device as its first device, using the
    /// default Argon2id cost. Slow on purpose (~0.1–1 s): call off the UI thread.
    pub fn init(data_dir: &Path, secret: &DbSecret, device_name: &str) -> Result<()> {
        Self::init_with_kdf(data_dir, secret, device_name, KdfParams::default())
    }

    pub fn init_with_kdf(data_dir: &Path, secret: &DbSecret, device_name: &str, kdf: KdfParams) -> Result<()> {
        Self::create(data_dir, secret, device_name, kdf, AccountKey::generate(), None, false).map(|_| ())
    }

    /// Restores an account on a new device from its 24-word recovery phrase
    /// (when every device of it is lost). Same account and safety numbers;
    /// this device becomes its primary and only device: the new device list
    /// outranks every earlier one, so contacts drop the lost devices once they
    /// see it (when they accept a new invite from this device).
    pub fn init_recovered(
        data_dir: &Path,
        secret: &DbSecret,
        device_name: &str,
        phrase: &str,
        kdf: KdfParams,
    ) -> Result<()> {
        let account = AccountKey::from_phrase(phrase)?;
        // Earlier lists count up from 1; a wall-clock version beats all of them.
        Self::create(data_dir, secret, device_name, kdf, account, Some(now_ms()), false).map(|_| ())
    }

    fn create(
        data_dir: &Path,
        secret: &DbSecret,
        device_name: &str,
        kdf: KdfParams,
        account: AccountKey,
        list_version: Option<u64>,
        persona: bool,
    ) -> Result<[u8; 16]> {
        if Self::is_initialized(data_dir) {
            return Err(StorageError::AlreadyInitialized.into());
        }
        std::fs::create_dir_all(data_dir)?;
        let db_path = data_dir.join(DB_FILE);
        let mut store = match secret {
            DbSecret::RawKey(k) => Store::open(&db_path, DbKey::Raw(k))?,
            DbSecret::Passphrase(p) => {
                // Key file first: a DB never exists without the parameters to open it.
                let kf = KeyFile::generate(kdf);
                kf.write_atomic(&data_dir.join(KDF_FILE))?;
                Store::open(&db_path, DbKey::Raw(&*kf.derive(p)?))?
            }
        };
        let device = DeviceKey::generate();
        let now = now_ms();
        let cert = DeviceCert::issue(&account, device.public(), device_name, now);
        store.init_identity(
            &LocalIdentity {
                account_id: account.id(),
                account_secret: account.to_bytes().to_vec(),
                device_id: device.id(),
                device_secret: device.to_bytes().to_vec(),
                device_cert: cert.to_bytes()?,
                device_name: device_name.to_owned(),
            },
            now,
        )?;
        if persona {
            store.mark_persona()?;
        }
        if let Some(version) = list_version {
            let list = DeviceList::issue(&account, version, vec![device.public()]);
            store.ensure_self(&account.id(), now)?;
            store.set_device_list(&account.id(), version, &list.to_bytes()?)?;
        }
        Ok(account.id())
    }

    /// Opens an initialized database. Does not touch the network until [`Core::start`].
    pub fn open(cfg: CoreConfig) -> Result<(Self, mpsc::UnboundedReceiver<Event>)> {
        if !Self::is_initialized(&cfg.data_dir) {
            return Err(CoreError::NotInitialized);
        }
        let lock = lock_data_dir(&cfg.data_dir)?;
        let mut store = unlock(&cfg.data_dir, &cfg.secret)?;
        let persona = store.is_persona()?;
        if persona {
            store.set_send_delay(Some(persona::send_delay));
        }
        let persona_direct = persona && group_ops::wants_onion(store.group()?.as_ref());
        let relay_access = store.relay_access()?.into_iter().map(|(a, c, r)| (a, (c, r))).collect();
        let hlc = Hlc::new(store.max_hlc()?);
        let my_mailboxes = store.my_mailboxes()?;
        let service_key = store.service_key(|| {
            let mut k = [0u8; 32];
            rand_core::OsRng.fill_bytes(&mut k);
            k
        })?;
        let li = store.local_identity()?.ok_or(CoreError::NotInitialized)?;
        let cert = DeviceCert::from_bytes(&li.device_cert)?;
        // E2EE keys: created on first open (also upgrades pre-M4 databases).
        let bundle = match store.olm_state()? {
            Some((_, bundle)) => DeviceBundle::from_bytes(&bundle)?,
            None => {
                let device_key = DeviceKey::from_bytes(&li.device_secret)?;
                let (account, ik, fb) = OlmAccount::generate();
                let bundle = DeviceBundle::issue(&device_key, cert.clone(), ik, fb);
                store.init_olm_state(&account.to_pickle()?, &bundle.to_bytes()?)?;
                bundle
            }
        };
        let primary = !li.account_secret.is_empty();
        if store.self_contact()?.is_none() {
            // First open (or a pre-M5 database): our account's device list is just us.
            if !primary {
                return Err(CoreError::Internal("device list missing".into()));
            }
            let account = AccountKey::from_bytes(&li.account_secret)?;
            let list = DeviceList::issue(&account, 1, vec![cert.device_pub]);
            store.ensure_self(&li.account_id, now_ms())?;
            store.set_device_list(&li.account_id, 1, &list.to_bytes()?)?;
        }
        if store.fallback_rotated_ms()? == 0 {
            // New (or upgraded) database: the current key starts its first period now.
            store.set_fallback_rotated_ms(now_ms())?;
        }
        let mut hlc = hlc;
        if store.local_routes()?.0 == 0 {
            // Real routes versions are always > 0; invites use 0, so any update wins over them.
            let (_, addr) = store.local_routes()?;
            store.set_local_routes(hlc.tick(now_ms()), addr.as_deref())?;
        }
        let me = Identity {
            account_id: li.account_id,
            device_id: li.device_id,
            cert,
            bundle,
            primary,
        };
        let (tx, rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            data_dir: cfg.data_dir,
            db: Arc::new(Mutex::new(store)),
            hlc: Mutex::new(hlc),
            transport: cfg.transport,
            mode: if persona { Mode::Mobile } else { cfg.mode },
            persona,
            me: RwLock::new(Arc::new(me)),
            device_key: DeviceKey::from_bytes(&li.device_secret)?,
            service_key: Mutex::new(service_key),
            listener: Mutex::new(None),
            events: tx,
            address: Mutex::new(None),
            my_mailboxes: Mutex::new(my_mailboxes),
            outbox_wake: Notify::new(),
            mailbox_wake: Notify::new(),
            outbox_run: tokio::sync::Mutex::new(()),
            mailbox_run: tokio::sync::Mutex::new(()),
            relay_status: Mutex::new(Default::default()),
            fast: fast::Fast::new(),
            focus_until: Default::default(),
            persona_direct: std::sync::atomic::AtomicBool::new(persona_direct),
            started: Default::default(),
            group_clock_skew: Default::default(),
            unreachable: Mutex::new(Default::default()),
            relay_access: Mutex::new(relay_access),
            persona_codes: Mutex::new(Default::default()),
        });
        Ok((
            Self {
                inner,
                tasks: Mutex::new(Vec::new()),
                _lock: lock,
            },
            rx,
        ))
    }

    pub fn mode(&self) -> Mode {
        self.inner.mode
    }

    pub fn device_name(&self) -> String {
        self.inner.me().cert.device_name.clone()
    }

    pub fn account_id_hex(&self) -> String {
        hex::encode(self.inner.me().account_id)
    }

    pub fn device_id_hex(&self) -> String {
        hex::encode(self.inner.me().device_id)
    }

    /// Whether this device holds the account key (can link / revoke devices).
    pub fn is_primary(&self) -> bool {
        self.inner.me().primary
    }

    pub fn is_running(&self) -> bool {
        !self.tasks.lock().unwrap().is_empty()
    }

    /// Brings up networking: inbound listener (Full mode) and the outbox worker.
    pub async fn start(&self) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }
        let mut handles = Vec::new();
        let (_, last_address) = self.inner.db(|s| s.local_routes()).await?;
        // An old fallback key is replaced (that also re-introduces us everywhere).
        self.inner.rotate_fallback(false).await?;
        // Devices that need our keys again (e.g. after an upgrade) get an introduction.
        let reintroduce = self.inner.db(|s| s.any_send_intro()).await?;
        self.inner.started.store(true, std::sync::atomic::Ordering::Relaxed);
        let published = if self.inner.listens() {
            self.inner.start_listener().await?
        } else if last_address.is_some() {
            // Switched to mobile mode: stop advertising the old address.
            self.inner.publish_routes(Some(None)).await?;
            true
        } else {
            false
        };
        if reintroduce && !published {
            self.inner.publish_routes(None).await?;
        }
        handles.push(tokio::spawn(net::outbox_loop(self.inner.clone())));
        handles.push(tokio::spawn(net::mailbox_loop(self.inner.clone())));
        if !self.inner.persona {
            handles.push(tokio::spawn(fast::worker(self.inner.clone())));
        }
        *self.tasks.lock().unwrap() = handles;
        Ok(())
    }

    /// Stops all network activity and flushes the database.
    /// Shells must call this before the OS suspends the app (iOS/Android background).
    pub async fn pause(&self) -> Result<()> {
        self.inner.started.store(false, std::sync::atomic::Ordering::Relaxed);
        let handles = std::mem::take(&mut *self.tasks.lock().unwrap());
        for h in &handles {
            h.abort();
        }
        for h in handles {
            let _ = h.await;
        }
        self.inner.stop_listener();
        self.inner.fast.shutdown();
        self.inner.db(|s| s.checkpoint()).await
    }

    pub async fn resume(&self) -> Result<()> {
        self.start().await
    }

    /// Re-encrypts the database under a new passphrase (new salt, given or default cost).
    /// Crash-safe: see `unlock`.
    pub async fn change_passphrase(&self, new_passphrase: &str, kdf: Option<KdfParams>) -> Result<()> {
        let pass = Zeroizing::new(new_passphrase.to_owned());
        let dir = self.inner.data_dir.clone();
        self.inner
            .db_core(move |store| {
                let kf = KeyFile::generate(kdf.unwrap_or_default());
                let key = kf.derive(&pass)?;
                let (cur, new) = (dir.join(KDF_FILE), dir.join(KDF_FILE_NEW));
                kf.write_atomic(&new)?;
                store.rekey(&key)?;
                std::fs::rename(&new, &cur)?;
                Ok(())
            })
            .await
    }

    /// Creates a new one-time invite (valid for [`INVITE_TTL_MS`], usable by one device).
    ///
    /// The onion address is only included when there is no relay mailbox to
    /// reach us through; otherwise it is sent encrypted after the contact is made.
    pub async fn invite(&self) -> Result<String> {
        let mut token = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut token);
        let bundle = self.inner.me().bundle.clone();
        self.inner
            .db_core(move |s| {
                let list = e2ee::own_list(s)?;
                let mut routes = e2ee::current_routes(s)?;
                routes.version = 0;
                if !routes.mailboxes.is_empty() {
                    routes.address = None;
                }
                if routes.address.is_none() && routes.mailboxes.is_empty() {
                    return Err(CoreError::NoRoute);
                }
                let now = now_ms();
                s.add_invite_token(&token, now, now + INVITE_TTL_MS)?;
                Ok(Invite {
                    bundle,
                    list,
                    token,
                    routes,
                }
                .encode())
            })
            .await
    }

    /// Adds a contact from their invite and sends them an encrypted contact
    /// request (our introduction + routes). Returns the stored name.
    pub async fn add_contact(&self, invite: &str, name: &str) -> Result<String> {
        let inv = Invite::decode(invite)?;
        let account_id = inv.bundle.cert.account_id()?;
        if account_id == self.inner.me().account_id {
            return Err(CoreError::SelfInvite);
        }
        let dev = invite::contact_device(&inv.bundle, &inv.routes, Some(inv.token))?;
        let name = name.to_owned();
        let inner = self.inner.clone();
        let stored = self
            .inner
            .db_core(move |s| {
                s.atomic(|s| {
                    let now = now_ms();
                    let stored = s.ensure_contact(&account_id, &name, now)?;
                    e2ee::apply_device_list(s, &account_id, &inv.bundle.cert.account_pub, &inv.list)?;
                    if !s.upsert_contact_device(&account_id, &dev, now)? {
                        return Err(CoreError::Internal("device belongs to another contact".into()));
                    }
                    e2ee::queue_routes(s, &inner, &account_id, &[dev.device_id], now)?;
                    e2ee::sync_contact(s, &inner, &account_id, None, now)?;
                    Ok(stored)
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(stored)
    }

    async fn contact(&self, name: &str) -> Result<Contact> {
        let n = name.to_owned();
        self.inner
            .db(move |s| s.contact_by_name(&n))
            .await?
            .ok_or_else(|| CoreError::UnknownContact(name.to_owned()))
    }

    /// Safety number to compare with the contact out of band (in person, by call).
    /// Equal on both sides iff nobody is in the middle.
    pub async fn safety_number(&self, name: &str) -> Result<String> {
        let c = self.contact(name).await?;
        let cert = c
            .devices
            .first()
            .ok_or_else(|| CoreError::NoDevices(name.to_owned()))
            .and_then(|d| Ok(DeviceCert::from_bytes(&d.device_cert)?))?;
        Ok(sealtor_crypto::safety_number(
            &self.inner.me().cert.account_pub,
            &cert.account_pub,
        ))
    }

    /// Marks a contact as verified (after comparing safety numbers) or not.
    /// Blocks a contact (or a group member) on this device: its messages and
    /// files are acknowledged but dropped unseen. Group rosters and votes
    /// from it still count. Returns the contact's name.
    pub async fn set_blocked(&self, name: &str, blocked: bool) -> Result<String> {
        let c = self.contact(name).await?;
        let (account, shown) = (c.account_id, c.name.clone());
        self.inner.db(move |s| s.set_blocked(&account, blocked)).await?;
        Ok(shown)
    }

    /// The accounts blocked on this device.
    pub async fn blocked(&self) -> Result<Vec<[u8; 16]>> {
        self.inner.db(|s| s.blocked_accounts()).await
    }

    pub async fn set_verified(&self, name: &str, verified: bool) -> Result<()> {
        let c = self.contact(name).await?;
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| {
                s.atomic(|s| {
                    s.set_verified(&c.account_id, verified)?;
                    e2ee::sync_contact(s, &inner, &c.account_id, None, now_ms())
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(())
    }

    /// Deletes a contact, its conversation and keys. Our routes (onion address
    /// and mailboxes) are rotated too, so the removed contact can no longer
    /// reach, probe or spam this device; remaining contacts get the new ones encrypted.
    pub async fn remove_contact(&self, name: &str) -> Result<()> {
        let c = self.contact(name).await?;
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| {
                s.atomic(|s| {
                    // Our other devices drop it too (and rotate their addresses).
                    let me = inner.me().account_id;
                    let own = e2ee::own_devices(s)?;
                    let removed = Content::ContactRemoved(c.account_id);
                    e2ee::queue_control(s, &inner, &me, &own, &removed, now_ms())?;
                    s.remove_contact(&c.account_id)?;
                    Ok(())
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        self.rotate_routes().await
    }

    /// New onion address (full mode) and new relay mailboxes; see [`Inner::rotate_routes`].
    /// A no-op error ([`CoreError::NoRoute`]) for a mobile device without relays.
    pub async fn rotate_routes(&self) -> Result<()> {
        match self.inner.rotate_routes().await {
            Err(CoreError::NoRoute) => Ok(()),
            r => r,
        }
    }

    // ------------------------------------------------------------ multi-device

    /// On a fresh device: a one-time code to enter on the primary device of the
    /// account this device should join (valid [`LINK_TTL_MS`]). Networking must
    /// be running so the primary's answer can arrive; [`Event::Linked`] follows.
    pub async fn link_code(&self) -> Result<String> {
        self.link_code_valid_for(LINK_TTL_MS).await
    }

    pub(crate) async fn link_code_valid_for(&self, ttl_ms: u64) -> Result<String> {
        let mut token = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut token);
        let bundle = self.inner.me().bundle.clone();
        self.inner
            .db_core(move |s| {
                if !s.contacts()?.is_empty() || !e2ee::own_devices(s)?.is_empty() {
                    return Err(CoreError::NotFresh);
                }
                let routes = e2ee::current_routes(s)?;
                if routes.address.is_none() && routes.mailboxes.is_empty() {
                    return Err(CoreError::NoRoute);
                }
                s.set_link_token(Some((&token, now_ms() + ttl_ms)))?;
                Ok(LinkRequest { bundle, token, routes }.encode())
            })
            .await
    }

    /// On the primary device: adds the device that showed `code` to this
    /// account. It receives its cert, our other devices and all contacts;
    /// contacts and other devices receive the new signed device list.
    /// Returns the new device's name.
    pub async fn link_device(&self, code: &str) -> Result<String> {
        let req = LinkRequest::decode(code)?;
        let me = self.inner.me();
        if !me.primary {
            return Err(CoreError::NotPrimary);
        }
        let new_pub = req.bundle.cert.device_pub;
        if new_pub == me.cert.device_pub {
            return Err(CoreError::AlreadyLinked);
        }
        let inner = self.inner.clone();
        let name = self
            .inner
            .db_core(move |s| {
                s.atomic(|s| {
                    let now = now_ms();
                    let li = s.local_identity()?.ok_or(CoreError::NotInitialized)?;
                    let account = AccountKey::from_bytes(&li.account_secret)?;
                    let old = e2ee::own_list(s)?;
                    if old.contains(&new_pub) {
                        return Err(CoreError::AlreadyLinked);
                    }
                    let mut devices = old.devices.clone();
                    devices.push(new_pub);
                    let list = DeviceList::issue(&account, old.version + 1, devices);
                    let name = req.bundle.cert.device_name.clone();
                    let cert = DeviceCert::issue(&account, new_pub, &name, now);
                    let device_id = cert.device_id()?;
                    s.set_device_list(&me.account_id, list.version, &list.to_bytes()?)?;
                    let dev = ContactDevice {
                        device_id,
                        device_cert: cert.to_bytes()?,
                        address: req.routes.address.clone(),
                        mailboxes: invite::mailboxes_of(&req.routes),
                        routes_version: req.routes.version,
                        olm_identity: Some(req.bundle.olm_identity),
                        olm_fallback: Some(req.bundle.olm_fallback),
                        // Its real bundle arrives with its first message.
                        ..Default::default()
                    };
                    if !s.upsert_contact_device(&me.account_id, &dev, now)? {
                        return Err(CoreError::Internal("device id belongs to a contact".into()));
                    }
                    let others: Vec<_> = s
                        .self_contact()?
                        .map(|c| c.devices)
                        .unwrap_or_default()
                        .iter()
                        .filter(|d| d.device_id != device_id)
                        .filter_map(e2ee::device_info)
                        .collect();
                    let other_ids: Vec<[u8; 16]> =
                        e2ee::own_devices(s)?.into_iter().filter(|d| *d != device_id).collect();
                    let link = Content::Link(Link {
                        token: req.token,
                        cert,
                        list: list.clone(),
                        devices: others,
                    });
                    e2ee::queue_control(s, &inner, &me.account_id, &[device_id], &link, now)?;
                    let update = Content::DeviceList(list);
                    e2ee::queue_control(s, &inner, &me.account_id, &other_ids, &update, now)?;
                    for c in s.contacts()? {
                        e2ee::sync_contact(s, &inner, &c.account_id, Some(device_id), now)?;
                        let ids: Vec<[u8; 16]> = c.devices.iter().map(|d| d.device_id).collect();
                        e2ee::queue_control(s, &inner, &c.account_id, &ids, &update, now)?;
                    }
                    Ok(name)
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(name)
    }

    /// On the primary device: the account's 24-word recovery phrase. Write it
    /// down offline; anyone who has it controls the account.
    pub async fn recovery_phrase(&self) -> Result<Zeroizing<String>> {
        if !self.inner.me().primary {
            return Err(CoreError::NotPrimary);
        }
        self.inner
            .db_core(|s| {
                let li = s.local_identity()?.ok_or(CoreError::NotInitialized)?;
                Ok(AccountKey::from_bytes(&li.account_secret)?.to_phrase())
            })
            .await
    }

    /// On a linked device, when the primary is lost: the recovery phrase makes
    /// this device the primary (it can then `revoke_device` the lost one).
    pub async fn promote_to_primary(&self, phrase: &str) -> Result<()> {
        let account = AccountKey::from_phrase(phrase)?;
        let me = self.inner.me();
        if account.public() != me.cert.account_pub {
            return Err(CoreError::WrongAccount);
        }
        if me.primary {
            return Ok(());
        }
        let secret = Zeroizing::new(account.to_bytes());
        self.inner.db(move |s| s.set_account_secret(secret.as_ref())).await?;
        self.inner.set_me(Arc::new(Identity {
            account_id: me.account_id,
            device_id: me.device_id,
            cert: me.cert.clone(),
            bundle: me.bundle.clone(),
            primary: true,
        }));
        Ok(())
    }

    /// This device and our other devices.
    pub async fn devices(&self) -> Result<Vec<OwnDevice>> {
        let me = self.inner.me();
        let others = self.inner.db(|s| s.self_contact()).await?;
        let mut out = vec![OwnDevice {
            device_id: hex::encode(me.device_id),
            name: me.cert.device_name.clone(),
            this_device: true,
            reachable: true,
        }];
        for d in others.map(|c| c.devices).unwrap_or_default() {
            let name = DeviceCert::from_bytes(&d.device_cert)
                .map(|c| c.device_name)
                .unwrap_or_default();
            out.push(OwnDevice {
                device_id: hex::encode(d.device_id),
                name,
                this_device: false,
                reachable: d.address.is_some() || !d.mailboxes.is_empty(),
            });
        }
        Ok(out)
    }

    /// On the primary device: removes a device (by name or id prefix) from the
    /// account. Contacts and our other devices stop talking to it. In full
    /// mode our address is rotated, since the removed device knew it.
    pub async fn revoke_device(&self, which: &str) -> Result<String> {
        let me = self.inner.me();
        if !me.primary {
            return Err(CoreError::NotPrimary);
        }
        let target = self
            .devices()
            .await?
            .into_iter()
            .filter(|d| !d.this_device && (d.name == which || (which.len() >= 4 && d.device_id.starts_with(which))))
            .collect::<Vec<_>>();
        let [target] = &target[..] else {
            return Err(CoreError::UnknownDevice(which.to_owned()));
        };
        let device_id: [u8; 16] = hex::decode(&target.device_id)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| CoreError::UnknownDevice(which.to_owned()))?;
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| {
                s.atomic(|s| {
                    let now = now_ms();
                    let li = s.local_identity()?.ok_or(CoreError::NotInitialized)?;
                    let account = AccountKey::from_bytes(&li.account_secret)?;
                    let (_, dev) = s
                        .contact_device(&device_id)?
                        .ok_or_else(|| CoreError::UnknownDevice(hex::encode(device_id)))?;
                    let gone = DeviceCert::from_bytes(&dev.device_cert)?.device_pub;
                    let old = e2ee::own_list(s)?;
                    let keep = old.devices.iter().copied().filter(|d| *d != gone).collect();
                    let list = DeviceList::issue(&account, old.version + 1, keep);
                    s.set_device_list(&me.account_id, list.version, &list.to_bytes()?)?;
                    s.remove_contact_devices(&[device_id])?;
                    let update = Content::DeviceList(list);
                    let own = e2ee::own_devices(s)?;
                    e2ee::queue_control(s, &inner, &me.account_id, &own, &update, now)?;
                    for c in s.contacts()? {
                        let ids: Vec<[u8; 16]> = c.devices.iter().map(|d| d.device_id).collect();
                        e2ee::queue_control(s, &inner, &c.account_id, &ids, &update, now)?;
                    }
                    Ok(())
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        self.rotate_routes().await?;
        Ok(target.name.clone())
    }

    /// Like [`Core::add_relay`], for a private relay: its access code is
    /// kept, and checked right away (a wrong code removes the relay again).
    pub async fn add_relay_with_code(&self, relay_address: &str, code: Option<&str>) -> Result<bool> {
        let Some(code) = code else {
            return self.add_relay(relay_address).await;
        };
        let code = sealtor_proto::parse_access_code(code).ok_or(CoreError::BadAccessCode)?;
        let addr = relay_address.trim().to_owned();
        self.store_relay_code(&addr, Some(code)).await?;
        let added = self.add_relay(&addr).await?;
        let mb = self
            .inner
            .my_mailboxes
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.relay_address == addr && m.retired_at_ms.is_none())
            .cloned();
        if let Some(mb) = mb {
            match net::register_now(&self.inner, &mb).await {
                Err(net::RegisterError::Refused) => {
                    self.remove_relay(&addr).await?;
                    self.store_relay_code(&addr, None).await?;
                    return Err(CoreError::AccessRefused(addr));
                }
                Err(net::RegisterError::Other(e)) => self.inner.emit(Event::Warning(format!(
                    "could not check the access code of {addr} yet ({e}); it is kept"
                ))),
                Ok(()) => {}
            }
        }
        Ok(added)
    }

    /// Gives a private relay a new access code (after it refused the old one).
    pub async fn set_relay_code(&self, relay_address: &str, code: &str) -> Result<()> {
        let code = sealtor_proto::parse_access_code(code).ok_or(CoreError::BadAccessCode)?;
        self.store_relay_code(relay_address.trim(), Some(code)).await?;
        self.inner.mailbox_wake.notify_one();
        Ok(())
    }

    /// Our access code for a relay, as people copy it.
    pub fn relay_code(&self, relay_address: &str) -> Option<String> {
        self.inner
            .relay_access
            .lock()
            .unwrap()
            .get(relay_address.trim())
            .and_then(|(c, _)| c.as_ref().map(sealtor_proto::access_code_text))
    }

    /// Relays that refused our access code (or want one).
    pub fn refused_relays(&self) -> Vec<String> {
        self.inner
            .relay_access
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, (_, r))| *r)
            .map(|(a, _)| a.clone())
            .collect()
    }

    async fn store_relay_code(&self, relay: &str, code: Option<sealtor_proto::AccessCode>) -> Result<()> {
        let r = relay.to_owned();
        self.inner.db(move |s| s.set_relay_code(&r, code.as_ref())).await?;
        self.inner
            .relay_access
            .lock()
            .unwrap()
            .insert(relay.to_owned(), (code, false));
        Ok(())
    }

    /// Creates a mailbox for this device on `relay_address` (idempotent).
    /// Returns `true` if it was new. Contacts learn about it from the next invite
    /// or direct connection.
    pub async fn add_relay(&self, relay_address: &str) -> Result<bool> {
        let mb = new_mailbox(relay_address);
        let registering = mb.clone();
        let added = self
            .inner
            .db(move |s| {
                let added = s.add_my_mailbox(&mb, now_ms())?;
                Ok((added, s.my_mailboxes()?))
            })
            .await;
        let (added, all) = added?;
        *self.inner.my_mailboxes.lock().unwrap() = all;
        if added {
            net::register_mailboxes(&self.inner, vec![registering]);
            self.inner.publish_routes(None).await?;
        }
        self.inner.mailbox_wake.notify_one();
        Ok(added)
    }

    /// Stops using a relay. Messages still waiting there are abandoned.
    pub async fn remove_relay(&self, relay_address: &str) -> Result<bool> {
        let addr = relay_address.trim().to_owned();
        let (removed, all) = self
            .inner
            .db(move |s| {
                let removed = s.remove_my_mailbox(&addr)?;
                Ok((removed, s.my_mailboxes()?))
            })
            .await?;
        *self.inner.my_mailboxes.lock().unwrap() = all;
        if removed {
            self.inner.publish_routes(None).await?;
        }
        Ok(removed)
    }

    pub fn relays(&self) -> Vec<String> {
        self.inner
            .my_mailboxes
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.retired_at_ms.is_none())
            .map(|m| m.relay_address.clone())
            .collect()
    }

    /// One bounded round of "collect mail + flush outbox", without starting the
    /// background workers. Meant for mobile background tasks (iOS BGAppRefreshTask /
    /// notification extension, Android WorkManager). Returns how many new messages arrived.
    pub async fn fetch_once(&self, timeout: std::time::Duration) -> Result<usize> {
        let inner = self.inner.clone();
        let work = async move {
            let received = net::run_mailboxes_once(&inner).await;
            net::run_outbox_once(&inner).await.ok();
            received
        };
        tokio::time::timeout(timeout, work)
            .await
            .map_err(|_| CoreError::Internal("fetch_once timed out".into()))
    }

    pub async fn contacts(&self) -> Result<Vec<Contact>> {
        self.inner.db(|s| s.contacts()).await
    }

    /// A contact and every device a message to it goes to: all of theirs,
    /// and our other devices (so the conversation is complete everywhere).
    async fn recipients(&self, contact: &str) -> Result<(Contact, Vec<[u8; 16]>)> {
        let name = contact.to_owned();
        let c = self
            .inner
            .db(move |s| s.contact_by_name(&name))
            .await?
            .ok_or_else(|| CoreError::UnknownContact(contact.to_owned()))?;
        if c.devices.is_empty() {
            return Err(CoreError::NoDevices(contact.to_owned()));
        }
        let mut targets: Vec<[u8; 16]> = c.devices.iter().map(|d| d.device_id).collect();
        targets.extend(
            self.inner
                .db(|s| s.self_contact())
                .await?
                .into_iter()
                .flat_map(|c| c.devices)
                .map(|d| d.device_id),
        );
        Ok((c, targets))
    }

    /// Queues a text message to every known device of the contact.
    pub async fn send(&self, contact: &str, text: &str) -> Result<Uuid> {
        if text.len() > MAX_TEXT_BYTES {
            return Err(CoreError::TooLong);
        }
        let (c, targets) = self.recipients(contact).await?;
        let id = Uuid::new_v4();
        let me = self.inner.me();
        let (acct, dev) = (me.account_id, me.device_id);
        let body = text.as_bytes().to_vec();
        let now = now_ms();
        let hlc = self.inner.hlc.lock().unwrap().tick(now);
        self.inner
            .db(move |s| {
                s.insert_outgoing(
                    MessageKind::Text,
                    id,
                    &c.account_id,
                    &acct,
                    &dev,
                    &body,
                    now,
                    hlc,
                    &targets,
                )
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(id)
    }

    /// Queues a file (at most [`MAX_FILE_BYTES`]) to every known device of the
    /// contact. `name` is cleaned with [`clean_name`]. The file is kept in the
    /// database, like received ones.
    pub async fn send_file(&self, contact: &str, name: &str, data: Vec<u8>) -> Result<FileInfo> {
        if data.len() > MAX_FILE_BYTES {
            return Err(CoreError::FileTooLarge);
        }
        let (c, targets) = self.recipients(contact).await?;
        self.queue_file(c.account_id, targets, name, data, false).await
    }

    /// Queues a file for `targets` in the conversation `peer` (a contact's
    /// account, or a group): its chunks, then its description.
    pub(crate) async fn queue_file(
        &self,
        peer: [u8; 16],
        targets: Vec<[u8; 16]>,
        name: &str,
        data: Vec<u8>,
        group: bool,
    ) -> Result<FileInfo> {
        let mut file_id = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut file_id);
        let meta = FileMeta {
            name: clean_name(name),
            size: data.len() as u64,
            sha256: files::sha256(&data),
            chunks: files::chunk_count(data.len() as u64),
        };
        let id = Uuid::new_v4();
        let me = self.inner.me();
        let (acct, dev) = (me.account_id, me.device_id);
        let inner = self.inner.clone();
        let info = self
            .inner
            .db_core(move |s| {
                s.atomic(|s| {
                    let now = now_ms();
                    s.set_file_meta(&acct, &file_id, &meta, now)?;
                    // Chunks first, so the description usually arrives last,
                    // when the file is already complete.
                    for (i, chunk) in data.chunks(CHUNK_SIZE).enumerate() {
                        let i = i as u32;
                        s.put_file_chunk(&acct, &file_id, i, chunk, now)?;
                        let mut body = file_id.to_vec();
                        body.extend_from_slice(&i.to_be_bytes());
                        let hlc = inner.hlc.lock().unwrap().tick(now);
                        s.insert_outgoing(
                            MessageKind::FileChunk,
                            Uuid::new_v4(),
                            &peer,
                            &acct,
                            &dev,
                            &body,
                            now,
                            hlc,
                            &targets,
                        )?;
                    }
                    s.set_file_status(&acct, &file_id, FileStatus::Complete)?;
                    let hlc = inner.hlc.lock().unwrap().tick(now);
                    if group {
                        let seq = s.next_group_seq(&peer)?;
                        s.put_group_sent(&id, seq)?;
                    }
                    let m =
                        s.insert_outgoing(MessageKind::File, id, &peer, &acct, &dev, &file_id, now, hlc, &targets)?;
                    let f = s.file(&acct, &file_id)?.ok_or(CoreError::NoSuchFile)?;
                    FileInfo::new(&m, &f).ok_or(CoreError::NoSuchFile)
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(info)
    }

    /// Every file of a conversation, oldest first.
    pub async fn files(&self, contact: &str) -> Result<Vec<FileInfo>> {
        let c = self.contact(contact).await?;
        let list = self.inner.db(move |s| s.conversation_files(&c.account_id)).await?;
        Ok(list.iter().filter_map(|(m, f)| FileInfo::new(m, f)).collect())
    }

    /// The name and content of a file that has fully arrived (or that we sent).
    pub async fn file_data(&self, message_id: Uuid) -> Result<(String, Vec<u8>)> {
        self.inner
            .db_core(move |s| {
                let m = s
                    .message(&message_id)?
                    .filter(|m| m.kind == MessageKind::File)
                    .ok_or(CoreError::NoSuchFile)?;
                let file_id: [u8; 16] = m.body.as_slice().try_into().map_err(|_| CoreError::NoSuchFile)?;
                let f = s.file(&m.sender_account, &file_id)?.ok_or(CoreError::NoSuchFile)?;
                let meta = f.meta.ok_or(CoreError::NoSuchFile)?;
                match f.status {
                    FileStatus::Complete => Ok((meta.name, s.file_data(&m.sender_account, &file_id)?)),
                    FileStatus::Incomplete => Err(CoreError::FileIncomplete),
                    FileStatus::Corrupt => Err(CoreError::FileCorrupt),
                }
            })
            .await
    }

    pub async fn history(&self, contact: &str, limit: u32) -> Result<Vec<StoredMessage>> {
        let name = contact.to_owned();
        let c = self
            .inner
            .db(move |s| s.contact_by_name(&name))
            .await?
            .ok_or_else(|| CoreError::UnknownContact(contact.to_owned()))?;
        self.inner.db(move |s| s.history(&c.account_id, limit)).await
    }
}

impl Core {
    // ------------------------------------------------------------ fast path

    /// The global fast path settings.
    pub async fn fast_settings(&self) -> Result<FastSettings> {
        self.inner.db(|s| fast::global(s)).await
    }

    /// Turns the master switch (`option: None`) or one option on or off.
    /// Turning anything off closes the sessions it no longer allows.
    pub async fn set_fast(&self, option: Option<FastOption>, on: bool) -> Result<()> {
        if self.inner.persona && on {
            return Err(CoreError::PersonaNoFast);
        }
        let name = option.map_or("enabled", FastOption::name);
        self.inner.db(move |s| s.set_fast_setting(name, on)).await?;
        fast::enforce(&self.inner).await
    }

    /// A contact's per-option settings.
    pub async fn contact_fast(&self, contact: &str) -> Result<Vec<(FastOption, FastOverride)>> {
        let account = self.contact_account(contact).await?;
        self.inner.db(move |s| fast::overrides(s, &account)).await
    }

    /// Sets one option for a contact. `On` is accepted only while the option
    /// (and the master switch) is on globally: the global settings are the ceiling.
    pub async fn set_contact_fast(&self, contact: &str, option: FastOption, value: FastOverride) -> Result<()> {
        let account = self.contact_account(contact).await?;
        if value == FastOverride::On {
            let g = self.fast_settings().await?;
            if !g.enabled || !g.get(option) {
                return Err(CoreError::FastNotGlobal(option.name()));
            }
        }
        let v = match value {
            FastOverride::Inherit => None,
            FastOverride::On => Some(true),
            FastOverride::Off => Some(false),
        };
        self.inner
            .db(move |s| s.set_contact_fast(&account, option.name(), v))
            .await?;
        fast::enforce(&self.inner).await
    }

    /// Offers a fast path to every device of `contact`, over the normal
    /// (Tor) channel. The outcome arrives as [`Event::FastPath`].
    pub async fn fast_connect(&self, contact: &str) -> Result<()> {
        if self.inner.persona {
            return Err(CoreError::PersonaNoFast);
        }
        let name = contact.to_owned();
        let c = self
            .inner
            .db(move |s| s.contact_by_name(&name))
            .await?
            .ok_or_else(|| CoreError::UnknownContact(contact.to_owned()))?;
        if c.devices.is_empty() {
            return Err(CoreError::NoDevices(contact.to_owned()));
        }
        let devices = c.devices.iter().map(|d| d.device_id).collect();
        fast::offer(&self.inner, c.account_id, devices).await
    }

    /// The open fast path sessions.
    pub async fn fast_sessions(&self) -> Result<Vec<FastSession>> {
        fast::sessions(&self.inner).await
    }

    async fn contact_account(&self, contact: &str) -> Result<[u8; 16]> {
        let name = contact.to_owned();
        Ok(self
            .inner
            .db(move |s| s.contact_by_name(&name))
            .await?
            .ok_or_else(|| CoreError::UnknownContact(contact.to_owned()))?
            .account_id)
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.inner.fast.shutdown();
        if let Ok(tasks) = self.tasks.get_mut() {
            for h in tasks.drain(..) {
                h.abort();
            }
        }
    }
}
