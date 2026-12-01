//! Fast path (`docs/FAST_PATH.md`): opt-in QUIC connections between contacts,
//! negotiated end-to-end encrypted over the normal (Tor) channel.
//!
//! The offering side is the QUIC client, the answering side the server; each
//! pins the other's certificate from the exchange. On the connection, every
//! stream carries the ordinary frame protocol (`Hello`, `Envelope`, `Ack`),
//! so messages are sealed, authorized and stored exactly as over Tor.
//!
//! This version implements the `lan` path only: private (and loopback)
//! addresses of this machine's interfaces.

use crate::payload::{Content, FastAnswer, FastCandidate, FastOffer};
use crate::{CoreError, Event, Inner, Result, e2ee, now_ms};
use rand_core::RngCore;
use sealtor_proto::{AccountId, DeviceId};
use sealtor_storage::{StorageError, Store};
use sealtor_transport::BoxStream;
use sealtor_transport::quic::{Fingerprint, QuicConn, QuicEndpoint};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// How long an offer, or an answer's permission to connect in, stays valid.
pub const OFFER_TTL_MS: u64 = 2 * 60 * 1000;
/// A session nobody used for this long is closed (the next transfer negotiates again).
const SESSION_IDLE: Duration = Duration::from_secs(10 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const JANITOR_EVERY: Duration = Duration::from_secs(30);
/// Sanity limits on what a peer may put in an offer or answer.
pub(crate) const MAX_CANDIDATES: usize = 16;
const MAX_ADDR_LEN: usize = 64;

/// One fast path setting. Paths in the order they are tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastOption {
    /// Direct, to a private address on the same network.
    Lan,
    /// Direct, through a port opened on the router (UPnP / NAT-PMP / PCP).
    Upnp,
    /// Direct, hole-punched with STUN.
    Direct,
    /// Forwarded by a relay over the clear internet.
    Relayed,
    /// Also ask public STUN servers, not only our relays.
    PublicStun,
}

impl FastOption {
    pub const ALL: [FastOption; 5] = [Self::Lan, Self::Upnp, Self::Direct, Self::Relayed, Self::PublicStun];

    pub fn name(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::Upnp => "upnp",
            Self::Direct => "direct",
            Self::Relayed => "relayed",
            Self::PublicStun => "public_stun",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.name() == s)
    }

    /// The global value until the user changes it.
    pub fn default_on(self) -> bool {
        matches!(self, Self::Lan | Self::Direct | Self::Relayed)
    }

    /// Whether this version can use it (the others are planned).
    pub fn implemented(self) -> bool {
        self == Self::Lan
    }
}

/// The global settings: a master switch, then one switch per option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastSettings {
    pub enabled: bool,
    pub options: Vec<(FastOption, bool)>,
}

impl FastSettings {
    pub fn get(&self, o: FastOption) -> bool {
        self.options.iter().any(|(k, v)| *k == o && *v)
    }
}

/// A contact's setting for one option, within the global ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastOverride {
    Inherit,
    On,
    Off,
}

/// An open fast path connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FastSession {
    pub contact: String,
    /// Short hex id of the contact's device.
    pub device: String,
    pub path: FastOption,
    /// The contact's address on this path (they see ours just the same).
    pub remote: String,
}

/// What happened to a fast path, for [`Event::FastPath`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FastState {
    Open {
        path: FastOption,
        remote: String,
    },
    Closed,
    /// The contact does not allow any path we offered (or has the fast path off).
    Declined,
    /// Both allow it, but no address worked.
    Failed(String),
}

// ---------------------------------------------------------------- settings

pub(crate) fn global(s: &Store) -> std::result::Result<FastSettings, StorageError> {
    let stored: HashMap<String, bool> = s.fast_settings()?.into_iter().collect();
    Ok(FastSettings {
        enabled: stored.get("enabled").copied().unwrap_or(false),
        options: FastOption::ALL
            .into_iter()
            .map(|o| (o, stored.get(o.name()).copied().unwrap_or(o.default_on())))
            .collect(),
    })
}

pub(crate) fn overrides(
    s: &Store,
    account: &AccountId,
) -> std::result::Result<Vec<(FastOption, FastOverride)>, StorageError> {
    let stored: HashMap<String, bool> = s.contact_fast(account)?.into_iter().collect();
    Ok(FastOption::ALL
        .into_iter()
        .map(|o| {
            let v = match stored.get(o.name()) {
                None => FastOverride::Inherit,
                Some(true) => FastOverride::On,
                Some(false) => FastOverride::Off,
            };
            (o, v)
        })
        .collect())
}

/// What we allow with `account`: the global switches are the ceiling, and a
/// contact can only turn options off within them.
pub(crate) fn allowed(s: &Store, account: &AccountId) -> std::result::Result<BTreeSet<FastOption>, StorageError> {
    let g = global(s)?;
    if !g.enabled {
        return Ok(BTreeSet::new());
    }
    Ok(overrides(s, account)?
        .into_iter()
        .filter(|(o, v)| g.get(*o) && *v != FastOverride::Off)
        .map(|(o, _)| o)
        .collect())
}

// ---------------------------------------------------------------- candidates

fn is_lan(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback(),
        IpAddr::V6(_) => false, // IPv6 needs scope handling; later.
    }
}

/// Our addresses for the paths in `paths`, best first.
fn candidates(local_port: u16, paths: &BTreeSet<FastOption>) -> Vec<FastCandidate> {
    let mut out = Vec::new();
    if paths.contains(&FastOption::Lan)
        && let Ok(ifs) = if_addrs::get_if_addrs()
    {
        let mut ips: Vec<IpAddr> = ifs.into_iter().map(|i| i.ip()).filter(is_lan).collect();
        // Loopback last: it only helps two devices on the same machine.
        ips.sort_by_key(|ip| ip.is_loopback());
        ips.dedup();
        out.extend(ips.into_iter().map(|ip| FastCandidate {
            path: FastOption::Lan,
            addr: SocketAddr::new(ip, local_port).to_string(),
        }));
    }
    out.truncate(MAX_CANDIDATES);
    out
}

/// Whether a peer's candidate is acceptable for `path` (no public address
/// may pose as a LAN one).
fn valid_candidate(c: &FastCandidate) -> Option<SocketAddr> {
    if c.addr.len() > MAX_ADDR_LEN {
        return None;
    }
    let addr: SocketAddr = c.addr.parse().ok()?;
    match c.path {
        FastOption::Lan if is_lan(&addr.ip()) => Some(addr),
        _ => None,
    }
}

pub(crate) fn valid_offer(o: &FastOffer) -> bool {
    o.candidates.len() <= MAX_CANDIDATES && o.candidates.iter().all(|c| c.addr.len() <= MAX_ADDR_LEN)
}

pub(crate) fn valid_answer(a: &FastAnswer) -> bool {
    a.candidates.len() <= MAX_CANDIDATES && a.candidates.iter().all(|c| c.addr.len() <= MAX_ADDR_LEN)
}

// ---------------------------------------------------------------- runtime

pub(crate) enum Job {
    Offer {
        account: AccountId,
        device: DeviceId,
        offer: FastOffer,
    },
    Answer {
        account: AccountId,
        device: DeviceId,
        answer: FastAnswer,
    },
}

struct Session {
    account: AccountId,
    conn: QuicConn,
    path: FastOption,
    last_used: Instant,
}

/// An offer of ours waiting for answers.
struct Pending {
    account: AccountId,
    expires_ms: u64,
}

/// A peer we answered, allowed to connect in until `expires_ms`.
struct Answered {
    account: AccountId,
    device: DeviceId,
    path: FastOption,
    expires_ms: u64,
}

pub(crate) struct Fast {
    endpoint: Mutex<Option<Arc<QuicEndpoint>>>,
    sessions: Mutex<HashMap<DeviceId, Session>>,
    offers: Mutex<HashMap<[u8; 16], Pending>>,
    answered: Mutex<HashMap<Fingerprint, Answered>>,
    jobs: mpsc::UnboundedSender<Job>,
    jobs_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Job>>,
    /// The endpoint's accept loop and every session's serving task.
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Fast {
    pub fn new() -> Self {
        let (jobs, rx) = mpsc::unbounded_channel();
        Self {
            endpoint: Mutex::new(None),
            sessions: Mutex::new(HashMap::new()),
            offers: Mutex::new(HashMap::new()),
            answered: Mutex::new(HashMap::new()),
            jobs,
            jobs_rx: tokio::sync::Mutex::new(rx),
            tasks: Mutex::new(Vec::new()),
        }
    }

    /// Hands an offer or answer received over Tor to the worker.
    pub fn job(&self, j: Job) {
        let _ = self.jobs.send(j);
    }

    /// The live connection to a device, if any; marks it used.
    pub fn connection(&self, device: &DeviceId) -> Option<QuicConn> {
        let mut sessions = self.sessions.lock().unwrap();
        let s = sessions.get_mut(device)?;
        s.last_used = Instant::now();
        Some(s.conn.clone())
    }

    fn sessions_snapshot(&self) -> Vec<(DeviceId, AccountId, FastOption, String)> {
        self.sessions
            .lock()
            .unwrap()
            .iter()
            .map(|(d, s)| (*d, s.account, s.path, s.conn.remote_address().to_string()))
            .collect()
    }

    /// Closes everything (pause, or the fast path was turned off).
    pub fn shutdown(&self) {
        for h in self.tasks.lock().unwrap().drain(..) {
            h.abort();
        }
        for (_, s) in self.sessions.lock().unwrap().drain() {
            s.conn.close();
        }
        self.offers.lock().unwrap().clear();
        self.answered.lock().unwrap().clear();
        if let Some(ep) = self.endpoint.lock().unwrap().take() {
            ep.close();
        }
    }
}

impl Drop for Fast {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// The endpoint, started (with its accept loop) on first use.
fn endpoint(inner: &Arc<Inner>) -> Result<Arc<QuicEndpoint>> {
    let mut slot = inner.fast.endpoint.lock().unwrap();
    if let Some(ep) = slot.as_ref() {
        return Ok(ep.clone());
    }
    let ep = Arc::new(QuicEndpoint::bind("0.0.0.0:0".parse().expect("valid address"))?);
    let task = tokio::spawn(accept_loop(Arc::downgrade(inner), ep.clone()));
    inner.fast.tasks.lock().unwrap().push(task);
    *slot = Some(ep.clone());
    Ok(ep)
}

async fn contact_name(inner: &Inner, account: AccountId) -> String {
    inner
        .db(move |s| s.contact_by_account(&account))
        .await
        .ok()
        .flatten()
        .map(|c| c.name)
        .unwrap_or_else(|| crate::short_hex(&account))
}

/// Takes a connected session into use: serves the peer's streams and
/// forgets the session when the connection ends.
async fn register(inner: &Arc<Inner>, account: AccountId, device: DeviceId, path: FastOption, conn: QuicConn) {
    let remote = conn.remote_address().to_string();
    let old = inner.fast.sessions.lock().unwrap().insert(
        device,
        Session {
            account,
            conn: conn.clone(),
            path,
            last_used: Instant::now(),
        },
    );
    if let Some(old) = old {
        old.conn.close();
    }
    let contact = contact_name(inner, account).await;
    inner.emit(Event::FastPath {
        contact: contact.clone(),
        state: FastState::Open { path, remote },
    });
    let task = tokio::spawn(serve(Arc::downgrade(inner), device, conn, contact));
    inner.fast.tasks.lock().unwrap().push(task);
    // Anything queued for this device can go now.
    inner.outbox_wake.notify_one();
}

async fn serve(inner: Weak<Inner>, device: DeviceId, conn: QuicConn, contact: String) {
    let mut handlers = tokio::task::JoinSet::new();
    loop {
        while handlers.try_join_next().is_some() {}
        let stream: BoxStream = match conn.accept_stream().await {
            Ok(s) => s,
            Err(_) => break,
        };
        let Some(i) = inner.upgrade() else { break };
        if let Some(s) = i.fast.sessions.lock().unwrap().get_mut(&device) {
            s.last_used = Instant::now();
        }
        handlers.spawn(async move {
            if let Err(e) = crate::net::handle_inbound(&i, stream).await {
                tracing::debug!("fast path stream ended: {e}");
            }
        });
    }
    let reason = conn.closed().await;
    tracing::debug!("fast path to {contact} closed: {reason}");
    let Some(inner) = inner.upgrade() else { return };
    let mut sessions = inner.fast.sessions.lock().unwrap();
    // Only if it is still this connection (not a newer one).
    if sessions.get(&device).is_some_and(|s| s.conn.peer() == conn.peer()) {
        sessions.remove(&device);
        drop(sessions);
        inner.emit(Event::FastPath {
            contact,
            state: FastState::Closed,
        });
    }
}

async fn accept_loop(inner: Weak<Inner>, ep: Arc<QuicEndpoint>) {
    while let Some(conn) = ep.accept().await {
        let Some(inner) = inner.upgrade() else { return };
        let peer = conn.peer();
        ep.disallow(&peer);
        let answered = inner.fast.answered.lock().unwrap().remove(&peer);
        match answered {
            Some(a) if a.expires_ms > now_ms() => register(&inner, a.account, a.device, a.path, conn).await,
            _ => conn.close(),
        }
    }
}

/// Handles offers and answers, and expires what is stale. Runs while the core runs.
pub(crate) async fn worker(inner: Arc<Inner>) {
    let mut rx = inner.fast.jobs_rx.lock().await;
    let mut janitor = tokio::time::interval(JANITOR_EVERY);
    loop {
        tokio::select! {
            job = rx.recv() => match job {
                Some(Job::Offer { account, device, offer }) => {
                    if let Err(e) = on_offer(&inner, account, device, offer).await {
                        tracing::debug!("fast path offer: {e}");
                    }
                }
                Some(Job::Answer { account, device, answer }) => on_answer(&inner, account, device, answer).await,
                None => return,
            },
            _ = janitor.tick() => expire(&inner),
        }
    }
}

fn expire(inner: &Inner) {
    let now = now_ms();
    inner.fast.offers.lock().unwrap().retain(|_, p| p.expires_ms > now);
    let ep = inner.fast.endpoint.lock().unwrap().clone();
    inner.fast.answered.lock().unwrap().retain(|fp, a| {
        let keep = a.expires_ms > now;
        if !keep && let Some(ep) = &ep {
            ep.disallow(fp);
        }
        keep
    });
    for s in inner.fast.sessions.lock().unwrap().values() {
        if s.last_used.elapsed() > SESSION_IDLE {
            s.conn.close();
        }
    }
}

async fn queue(inner: &Arc<Inner>, account: AccountId, targets: Vec<DeviceId>, content: Content) -> Result<()> {
    let i = inner.clone();
    inner
        .db_core(move |s| e2ee::queue_control(s, &i, &account, &targets, &content, now_ms()))
        .await?;
    inner.outbox_wake.notify_one();
    Ok(())
}

/// Offers a fast path to every device of `account`.
pub(crate) async fn offer(inner: &Arc<Inner>, account: AccountId, devices: Vec<DeviceId>) -> Result<()> {
    let paths: BTreeSet<FastOption> = inner
        .db(move |s| allowed(s, &account))
        .await?
        .into_iter()
        .filter(|o| o.implemented())
        .collect();
    if paths.is_empty() {
        return Err(CoreError::FastOff);
    }
    let ep = endpoint(inner)?;
    let cands = candidates(ep.local_addr()?.port(), &paths);
    if cands.is_empty() {
        return Err(CoreError::FastNoAddress);
    }
    let mut session = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut session);
    let expires_ms = now_ms() + OFFER_TTL_MS;
    inner
        .fast
        .offers
        .lock()
        .unwrap()
        .insert(session, Pending { account, expires_ms });
    let offer = FastOffer {
        session,
        cert: ep.fingerprint(),
        candidates: cands,
        expires_ms,
    };
    queue(inner, account, devices, Content::FastOffer(offer)).await
}

async fn on_offer(inner: &Arc<Inner>, account: AccountId, device: DeviceId, offer: FastOffer) -> Result<()> {
    if offer.expires_ms <= now_ms() {
        return Ok(());
    }
    let mine = inner.db(move |s| allowed(s, &account)).await?;
    // Paths we both allow, best first, that this version can use.
    let usable: BTreeSet<FastOption> = offer
        .candidates
        .iter()
        .map(|c| c.path)
        .filter(|p| mine.contains(p) && p.implemented())
        .collect();
    let decline = FastAnswer {
        session: offer.session,
        cert: None,
        candidates: Vec::new(),
    };
    let Some(&path) = usable.first() else {
        return queue(inner, account, vec![device], Content::FastAnswer(decline)).await;
    };
    let ep = endpoint(inner)?;
    let cands = candidates(ep.local_addr()?.port(), &usable);
    if cands.is_empty() {
        return queue(inner, account, vec![device], Content::FastAnswer(decline)).await;
    }
    ep.allow(offer.cert);
    inner.fast.answered.lock().unwrap().insert(
        offer.cert,
        Answered {
            account,
            device,
            path,
            expires_ms: now_ms() + OFFER_TTL_MS,
        },
    );
    let answer = FastAnswer {
        session: offer.session,
        cert: Some(ep.fingerprint()),
        candidates: cands,
    };
    queue(inner, account, vec![device], Content::FastAnswer(answer)).await
}

async fn on_answer(inner: &Arc<Inner>, account: AccountId, device: DeviceId, answer: FastAnswer) {
    let ours = inner
        .fast
        .offers
        .lock()
        .unwrap()
        .get(&answer.session)
        .is_some_and(|p| p.account == account && p.expires_ms > now_ms());
    if !ours {
        return;
    }
    let contact = contact_name(inner, account).await;
    let Some(cert) = answer.cert else {
        inner.emit(Event::FastPath {
            contact,
            state: FastState::Declined,
        });
        return;
    };
    // Our settings may have changed since the offer.
    let mine = match inner.db(move |s| allowed(s, &account)).await {
        Ok(m) => m,
        Err(_) => return,
    };
    let Ok(ep) = endpoint(inner) else { return };
    let mut tried = Vec::new();
    let mut cands: Vec<&FastCandidate> = answer.candidates.iter().filter(|c| mine.contains(&c.path)).collect();
    cands.sort_by_key(|c| c.path);
    for c in cands {
        let Some(addr) = valid_candidate(c) else { continue };
        match tokio::time::timeout(CONNECT_TIMEOUT, ep.connect(addr, cert)).await {
            Ok(Ok(conn)) => {
                register(inner, account, device, c.path, conn).await;
                return;
            }
            Ok(Err(e)) => tried.push(format!("{addr}: {e}")),
            Err(_) => tried.push(format!("{addr}: timed out")),
        }
    }
    inner.emit(Event::FastPath {
        contact,
        state: FastState::Failed(if tried.is_empty() {
            "no usable address".into()
        } else {
            tried.join("; ")
        }),
    });
}

/// Closes sessions the settings no longer allow.
pub(crate) async fn enforce(inner: &Arc<Inner>) -> Result<()> {
    for (device, account, path, _) in inner.fast.sessions_snapshot() {
        let ok = inner.db(move |s| allowed(s, &account)).await?.contains(&path);
        if !ok && let Some(s) = inner.fast.sessions.lock().unwrap().remove(&device) {
            s.conn.close();
        }
    }
    Ok(())
}

/// The open sessions, with contact names.
pub(crate) async fn sessions(inner: &Arc<Inner>) -> Result<Vec<FastSession>> {
    let mut out = Vec::new();
    for (device, account, path, remote) in inner.fast.sessions_snapshot() {
        out.push(FastSession {
            contact: contact_name(inner, account).await,
            device: crate::short_hex(&device),
            path,
            remote,
        });
    }
    out.sort_by(|a, b| a.contact.cmp(&b.contact));
    Ok(out)
}
