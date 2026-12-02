//! Tor onion-service transport via Arti (feature `tor`).
//!
//! - One `TorClient` per process; state/cache dirs are chosen by the caller.
//! - The keystore is **ephemeral** (in memory): the onion identity key is
//!   supplied by the caller on every `listen` (from the encrypted database for
//!   clients, from an injected secret for relays) and never written by Arti.
//! - Only streams to our virtual port are accepted; everything else is refused.
//! - Each service key gets its own onion-service nickname, so a rotated key
//!   launches as a new service while Arti still remembers the old one.

use crate::{Address, BoxStream, Lane, Listener, ServiceKey, Transport};
use arti_client::config::{CfgPath, TorClientConfigBuilder};
use arti_client::isolation::IsolationHelper;
use arti_client::{StreamPrefs, TorClient, TorClientConfig};
use async_trait::async_trait;
use futures::StreamExt;
use safelog::DisplayRedacted;
use std::collections::HashSet;
use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tor_cell::relaycell::msg::{Connected, End};
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{HsNickname, RendRequest, RunningOnionService, StreamRequest, handle_rend_requests};
use tor_llcrypto::pk::ed25519;
use tor_proto::stream::IncomingStreamRequest;

fn io_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn hs_keypair(key: &ServiceKey) -> HsIdKeypair {
    let kp = ed25519::Keypair::from_bytes(key);
    HsIdKeypair::from(ed25519::ExpandedKeypair::from(&kp))
}

/// The `.onion` hostname that `key` publishes, computed offline.
pub fn onion_hostname(key: &ServiceKey) -> String {
    let id: HsId = HsIdKey::from(&hs_keypair(key)).id();
    id.display_unredacted().to_string()
}

pub struct ArtiConfig {
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    /// Local name prefix of the onion service(s) (scopes Arti's per-service state).
    pub nickname: String,
    /// Virtual port the service listens on, e.g. 7000 for clients, 7100 for relays.
    pub port: u16,
    /// Extra Arti configuration (TOML, `TorClientConfig` format), applied
    /// before our own settings. Used to join a private test network
    /// (chutney writes one as `nodes/arti.toml`); `None` = the public Tor network.
    pub extra_config: Option<PathBuf>,
}

impl ArtiConfig {
    /// Reads `SEALTOR_ARTI_CONFIG` (path of an extra Arti TOML file), if set.
    pub fn extra_config_from_env() -> Option<PathBuf> {
        std::env::var_os("SEALTOR_ARTI_CONFIG").map(PathBuf::from)
    }
}

pub struct ArtiTransport {
    client: Arc<TorClient<tor_rtcompat::PreferredRuntime>>,
    nickname: String,
    port: u16,
    /// Nicknames whose key is already in the (ephemeral) keystore.
    loaded: std::sync::Mutex<HashSet<String>>,
}

impl ArtiTransport {
    /// Builds the client and bootstraps it. `progress` receives (percent, description).
    pub async fn bootstrap(cfg: ArtiConfig, progress: impl Fn(u8, String) + Send + 'static) -> io::Result<Self> {
        // Fails harmlessly if the host app already installed a provider.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = Self::client_config(&cfg)?;
        let client = TorClient::builder()
            .config(config)
            .create_unbootstrapped()
            .map_err(io_err)?;

        let mut events = client.bootstrap_events();
        let reporter = tokio::spawn(async move {
            let mut last = u8::MAX;
            while let Some(status) = events.next().await {
                let pct = (status.as_frac() * 100.0) as u8;
                if pct != last {
                    last = pct;
                    progress(pct, status.to_string());
                }
                if status.ready_for_traffic() {
                    break;
                }
            }
        });
        let result = client.bootstrap().await;
        reporter.abort();
        result.map_err(io_err)?;

        let _: HsNickname = cfg.nickname.parse().map_err(io_err)?; // validate early
        Ok(Self {
            client,
            nickname: cfg.nickname,
            port: cfg.port,
            loaded: Default::default(),
        })
    }

    fn client_config(cfg: &ArtiConfig) -> io::Result<TorClientConfig> {
        private_dir(&cfg.state_dir)?;
        private_dir(&cfg.cache_dir)?;
        // Onion-service state from earlier runs (introduction points and
        // their replay logs) refers to keys that lived only in the previous
        // process's ephemeral keystore. Arti would log a "bug: missing
        // previous key" error for each one and make new ones anyway.
        match std::fs::remove_dir_all(cfg.state_dir.join("hss")) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let mut b = match &cfg.extra_config {
            Some(path) => {
                let text = std::fs::read_to_string(path)?;
                toml::from_str::<TorClientConfigBuilder>(&text)
                    .map_err(|e| io_err(format!("{}: {e}", path.display())))?
            }
            None => TorClientConfigBuilder::default(),
        };
        b.storage()
            .state_dir(CfgPath::new_literal(&cfg.state_dir))
            .cache_dir(CfgPath::new_literal(&cfg.cache_dir));
        b.storage()
            .keystore()
            .primary()
            .kind(tor_keymgr::config::ArtiKeystoreKind::Ephemeral.into());
        b.build().map_err(io_err)
    }
}

/// Creates `dir` (and missing parents) and makes it owner-only, as Arti's
/// permission checks require for its state.
fn private_dir(dir: &std::path::Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        if let Some(parent) = dir.parent() {
            // e.g. `<data>/tor`; leave the user's own data dir alone.
            if parent.file_name().is_some_and(|n| n == "tor") {
                std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
            }
        }
    }
    Ok(())
}

struct OnionListener {
    _service: Arc<RunningOnionService>,
    incoming: Mutex<mpsc::Receiver<BoxStream>>,
    public: Address,
    pump: JoinHandle<()>,
}

impl Drop for OnionListener {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

#[async_trait]
impl Listener for OnionListener {
    async fn accept(&self) -> io::Result<BoxStream> {
        self.incoming
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io_err("onion service stopped"))
    }

    fn public_address(&self) -> Address {
        self.public.clone()
    }

    fn health(&self) -> Option<crate::ServiceHealth> {
        use tor_hsservice::status::State;
        let status = self._service.status();
        let (state, reachable) = match status.state() {
            State::Shutdown => ("stopped", false),
            State::Bootstrapping => ("starting", false),
            State::DegradedReachable => ("degraded", true),
            State::DegradedUnreachable => ("unreachable", false),
            State::Running => ("running", true),
            State::Recovering => ("recovering", false),
            State::Broken => ("broken", false),
            _ => ("unknown", false),
        };
        Some(crate::ServiceHealth {
            state,
            reachable,
            problem: status.current_problem().map(|p| format!("{p:?}")),
        })
    }
}

async fn handle_stream(req: StreamRequest, port: u16, tx: mpsc::Sender<BoxStream>) {
    let wanted = matches!(req.request(), IncomingStreamRequest::Begin(b) if b.port() == port);
    if !wanted {
        let _ = req.reject(End::new_misc()).await;
        return;
    }
    match req.accept(Connected::new_empty()).await {
        Ok(stream) => {
            let _ = tx.send(Box::new(stream)).await;
        }
        Err(e) => tracing::debug!("failed to accept onion stream: {e}"),
    }
}

fn start_listener<S>(launched: Option<(Arc<RunningOnionService>, S)>, port: u16) -> io::Result<OnionListener>
where
    S: futures::Stream<Item = RendRequest> + Send + 'static,
{
    let (service, rend_requests) = launched.ok_or_else(|| io_err("onion service disabled"))?;
    let public = format!(
        "{}:{}",
        service
            .onion_address()
            .ok_or_else(|| io_err("onion address unavailable"))?
            .display_unredacted(),
        port
    );
    let (tx, rx) = mpsc::channel(64);
    let pump = tokio::spawn(async move {
        let mut requests = std::pin::pin!(handle_rend_requests(rend_requests));
        while let Some(req) = requests.next().await {
            tokio::spawn(handle_stream(req, port, tx.clone()));
        }
    });
    Ok(OnionListener {
        _service: service,
        incoming: Mutex::new(rx),
        public,
        pump,
    })
}

#[async_trait]
impl Transport for ArtiTransport {
    async fn listen(&self, key: &ServiceKey) -> io::Result<Box<dyn Listener>> {
        // Nickname derived from the public address: stable per key, distinct after rotation.
        let host = onion_hostname(key);
        let nickname = format!("{}-{}", self.nickname, &host[..12]);
        let config = OnionServiceConfigBuilder::default()
            .nickname(nickname.parse::<HsNickname>().map_err(io_err)?)
            .build()
            .map_err(io_err)?;
        // The ephemeral keystore keeps the key for the life of the process, and
        // inserting it twice is an error: only hand it over on a key's first launch.
        let first_launch = self.loaded.lock().unwrap().insert(nickname);
        let listener = if !first_launch {
            let launched = self.client.launch_onion_service(config).map_err(io_err)?;
            start_listener(launched, self.port)?
        } else {
            let launched = self
                .client
                .launch_onion_service_with_hsid(config, hs_keypair(key))
                .map_err(io_err)?;
            start_listener(launched, self.port)?
        };
        Ok(Box::new(listener))
    }

    async fn connect(&self, addr: &Address, lane: Lane) -> io::Result<BoxStream> {
        let mut prefs = StreamPrefs::new();
        prefs.set_isolation(lane);
        let stream = self
            .client
            .connect_with_prefs(addr.as_str(), &prefs)
            .await
            .map_err(io_err)?;
        Ok(Box::new(stream))
    }
}

/// Streams share a circuit only within one lane. For onion services Arti
/// keys its rendezvous circuits by this too, so two lanes to the same relay
/// get two separate rendezvous circuits.
impl IsolationHelper for Lane {
    fn compatible_same_type(&self, other: &Self) -> bool {
        self == other
    }
    fn join_same_type(&self, other: &Self) -> Option<Self> {
        (self == other).then_some(*self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn onion_hostname_is_stable_and_v3() {
        let a = onion_hostname(&[1; 32]);
        assert_eq!(a, onion_hostname(&[1; 32]));
        assert_ne!(a, onion_hostname(&[2; 32]));
        assert!(a.ends_with(".onion"));
        assert_eq!(a.len(), 56 + ".onion".len());
    }
}
