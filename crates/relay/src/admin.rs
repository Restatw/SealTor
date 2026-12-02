//! Local admin socket: `<state dir>/admin.sock`, a Unix socket only the
//! relay's user (and root) can open. Never reachable over the network.
//!
//! One request per connection, one line:
//! - `status` → the [`Status`] as TOML;
//! - `reload` → `ok <what changed>` or `error <why>`;
//! - `history` → five-minute buckets of the last day ([`crate::history`]);
//! - `logs` → recent warnings and notices ([`crate::logring`]);
//! - `selftest` → `ok started` (or `ok running`); the outcome shows in `status`.
//!
//! Replies carry aggregate numbers only, never a mailbox id.
//!
//! Elsewhere than on Unix there is no admin socket: `status`, `monitor` and
//! `reload` report that they are not available.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use crate::history::{Bucket, History};
use crate::logring::{LogLine, LogRing};
use crate::probe::SelfTest;
use crate::status::{Status, current};
use anyhow::{Context, bail};
use sealtor_relay::Shared;
use sealtor_transport::{ServiceHealth, Transport};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub const SOCKET_NAME: &str = "admin.sock";

pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SOCKET_NAME)
}

/// Re-reads the settings and applies them; returns a summary.
pub type Reload = std::sync::Arc<dyn Fn() -> anyhow::Result<String> + Send + Sync>;

/// The onion service's health, if the transport can tell.
pub type Health = Arc<dyn Fn() -> Option<ServiceHealth> + Send + Sync>;

/// Everything the admin socket answers from.
#[derive(Clone)]
pub struct Admin {
    pub store: Shared,
    pub address: String,
    pub started: u64,
    pub reload: Reload,
    /// `tor` or `tcp`.
    pub transport_kind: &'static str,
    pub config_file: Option<String>,
    pub state_dir_on_ram: Option<bool>,
    pub health: Option<Health>,
    /// For the self-test.
    pub transport: Option<Arc<dyn Transport>>,
    pub history: Arc<Mutex<History>>,
    pub logs: LogRing,
    /// (a self-test is running, the last outcome).
    pub self_test: Arc<Mutex<(bool, Option<SelfTest>)>>,
}

impl Admin {
    /// An admin view with nothing but the store and a reload (tests).
    pub fn new(store: Shared, address: impl Into<String>, reload: Reload) -> Self {
        Self {
            store,
            address: address.into(),
            started: crate::status::unix_now(),
            reload,
            transport_kind: "tcp",
            config_file: None,
            state_dir_on_ram: None,
            health: None,
            transport: None,
            history: Default::default(),
            logs: LogRing::default(),
            self_test: Default::default(),
        }
    }

    pub async fn status(&self) -> Status {
        let mut s = current(&self.store, &self.address, self.started).await;
        s.transport = self.transport_kind.into();
        s.config_file = self.config_file.clone();
        s.state_dir_on_ram = self.state_dir_on_ram;
        s.swap = crate::probe::swap_on();
        if let Some(h) = self.health.as_ref().and_then(|h| h()) {
            s.onion_state = Some(h.state.into());
            s.onion_reachable = Some(h.reachable);
            s.onion_problem = h.problem;
        }
        let t = self.self_test.lock().unwrap_or_else(|e| e.into_inner());
        s.self_test_running = t.0;
        s.self_test = t.1.clone();
        s
    }

    /// Adds a reading to the history (every few seconds).
    pub async fn sample(&self) {
        let s = self.status().await;
        self.history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sample(&s, crate::status::unix_now());
    }

    /// Starts a self-test unless one is running.
    pub fn start_self_test(&self) -> &'static str {
        let Some(transport) = self.transport.clone() else {
            return "unavailable";
        };
        {
            let mut t = self.self_test.lock().unwrap_or_else(|e| e.into_inner());
            if t.0 {
                return "running";
            }
            t.0 = true;
        }
        let (state, address) = (self.self_test.clone(), self.address.clone());
        tokio::spawn(async move {
            let outcome = crate::probe::self_test(transport, address).await;
            if outcome.ok {
                tracing::info!(secs = outcome.secs, "self-test: reachable");
            } else {
                tracing::warn!("self-test failed: {}", outcome.error.as_deref().unwrap_or(""));
            }
            *state.lock().unwrap_or_else(|e| e.into_inner()) = (false, Some(outcome));
        });
        "started"
    }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    const TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_REQUEST: u64 = 64;
    const MAX_REPLY: u64 = 256 * 1024;

    /// Binds the socket (owner-only), replacing a stale one.
    pub fn bind(state_dir: &Path) -> anyhow::Result<UnixListener> {
        use std::os::unix::fs::PermissionsExt;
        let path = socket_path(state_dir);
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("cannot remove {}", path.display()));
            }
            _ => {}
        }
        let l = UnixListener::bind(&path).with_context(|| format!("cannot bind {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        Ok(l)
    }

    pub async fn serve(listener: UnixListener, admin: Admin) {
        loop {
            let Ok((s, _)) = listener.accept().await else { continue };
            let admin = admin.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(TIMEOUT, answer(s, &admin)).await;
            });
        }
    }

    async fn answer(s: UnixStream, admin: &Admin) -> std::io::Result<()> {
        let (r, mut w) = s.into_split();
        let mut line = String::new();
        BufReader::new(r.take(MAX_REQUEST)).read_line(&mut line).await?;
        let reply = match line.trim() {
            "status" => toml::to_string(&admin.status().await).map_err(std::io::Error::other)?,
            "history" => {
                let buckets = admin.history.lock().unwrap_or_else(|e| e.into_inner()).buckets();
                crate::history::encode(&buckets)
            }
            "logs" => crate::logring::encode(&admin.logs.lines()),
            "selftest" => format!("ok {}\n", admin.start_self_test()),
            "reload" => {
                let reload = admin.reload.clone();
                match tokio::task::spawn_blocking(move || reload()).await {
                    Ok(Ok(summary)) => format!("ok {summary}\n"),
                    Ok(Err(e)) => format!("error {e:#}\n"),
                    Err(e) => format!("error {e}\n"),
                }
            }
            _ => "error unknown request\n".into(),
        };
        w.write_all(reply.as_bytes()).await?;
        w.shutdown().await
    }

    pub async fn request(state_dir: &Path, req: &str) -> anyhow::Result<String> {
        let path = socket_path(state_dir);
        let go = async {
            let mut s = UnixStream::connect(&path).await.with_context(|| {
                format!(
                    "cannot reach the relay at {} — is it running with state dir {}? (it may need sudo)",
                    path.display(),
                    state_dir.display()
                )
            })?;
            s.write_all(format!("{req}\n").as_bytes()).await?;
            let mut out = String::new();
            s.take(MAX_REPLY).read_to_string(&mut out).await?;
            anyhow::Ok(out)
        };
        tokio::time::timeout(TIMEOUT, go)
            .await
            .context("the relay did not answer")?
    }
}

#[cfg(unix)]
pub use imp::{bind, serve};

#[cfg(unix)]
pub async fn status(state_dir: &Path) -> anyhow::Result<Status> {
    let text = imp::request(state_dir, "status").await?;
    toml::from_str(&text).context("unexpected reply from the relay")
}

#[cfg(unix)]
pub async fn reload(state_dir: &Path) -> anyhow::Result<String> {
    let reply = imp::request(state_dir, "reload").await?;
    match reply.trim_end().split_once(' ') {
        Some(("ok", s)) => Ok(s.into()),
        Some(("error", e)) => bail!("{e}"),
        _ => bail!("unexpected reply from the relay"),
    }
}

#[cfg(unix)]
pub async fn history(state_dir: &Path) -> anyhow::Result<Vec<Bucket>> {
    crate::history::decode(&imp::request(state_dir, "history").await?)
}

#[cfg(unix)]
pub async fn logs(state_dir: &Path) -> anyhow::Result<Vec<LogLine>> {
    Ok(crate::logring::decode(&imp::request(state_dir, "logs").await?))
}

/// Starts a self-test; returns `started`, `running` or `unavailable`.
#[cfg(unix)]
pub async fn self_test(state_dir: &Path) -> anyhow::Result<String> {
    let reply = imp::request(state_dir, "selftest").await?;
    match reply.trim_end().split_once(' ') {
        Some(("ok", s)) => Ok(s.into()),
        _ => bail!("unexpected reply from the relay"),
    }
}

#[cfg(not(unix))]
pub async fn history(_state_dir: &Path) -> anyhow::Result<Vec<Bucket>> {
    bail!("the admin socket needs a Unix system")
}

#[cfg(not(unix))]
pub async fn logs(_state_dir: &Path) -> anyhow::Result<Vec<LogLine>> {
    bail!("the admin socket needs a Unix system")
}

#[cfg(not(unix))]
pub async fn self_test(_state_dir: &Path) -> anyhow::Result<String> {
    bail!("the admin socket needs a Unix system")
}

#[cfg(not(unix))]
pub async fn status(_state_dir: &Path) -> anyhow::Result<Status> {
    bail!("the admin socket needs a Unix system")
}

#[cfg(not(unix))]
pub async fn reload(_state_dir: &Path) -> anyhow::Result<String> {
    bail!("the admin socket needs a Unix system")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use sealtor_relay::{Limits, new_store};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn status_and_reload_over_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(Limits::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let on_reload: Reload = Arc::new(move || {
            if c.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok("max_total_mib 256 → 512".into())
            } else {
                bail!("bad config")
            }
        });
        let l = bind(dir.path()).unwrap();
        let admin = Admin::new(store, "x.onion:7100", on_reload);
        admin.sample().await;
        tracing::subscriber::with_default(
            {
                use tracing_subscriber::prelude::*;
                tracing_subscriber::registry().with(admin.logs.clone())
            },
            || tracing::warn!("something odd"),
        );
        tokio::spawn(serve(l, admin));

        let s = status(dir.path()).await.unwrap();
        assert_eq!((s.address.as_str(), s.max_mailboxes), ("x.onion:7100", 4096));
        assert_eq!(reload(dir.path()).await.unwrap(), "max_total_mib 256 → 512");
        assert_eq!(reload(dir.path()).await.unwrap_err().to_string(), "bad config");
        assert!(imp::request(dir.path(), "nonsense").await.unwrap().starts_with("error"));
        assert_eq!(history(dir.path()).await.unwrap().len(), 1);
        assert_eq!(logs(dir.path()).await.unwrap()[0].text, "something odd");
        assert_eq!(self_test(dir.path()).await.unwrap(), "unavailable", "no transport here");

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(socket_path(dir.path())).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No relay there.
        assert!(status(&dir.path().join("none")).await.is_err());
    }
}
