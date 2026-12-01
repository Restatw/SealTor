//! Local admin socket: `<state dir>/admin.sock`, a Unix socket only the
//! relay's user (and root) can open. Never reachable over the network.
//!
//! One request per connection, one line: `status` → the [`Status`] as TOML;
//! `reload` → `ok <what changed>` or `error <why>`. Replies carry aggregate
//! numbers only, never a mailbox id.
//!
//! Elsewhere than on Unix there is no admin socket: `status`, `monitor` and
//! `reload` report that they are not available.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

use crate::status::{Status, current};
use anyhow::{Context, bail};
use std::path::{Path, PathBuf};

pub const SOCKET_NAME: &str = "admin.sock";

pub fn socket_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SOCKET_NAME)
}

/// Re-reads the settings and applies them; returns a summary.
pub type Reload = std::sync::Arc<dyn Fn() -> anyhow::Result<String> + Send + Sync>;

#[cfg(unix)]
mod imp {
    use super::*;
    use sealtor_relay::Shared;
    use std::time::Duration;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    const TIMEOUT: Duration = Duration::from_secs(5);
    const MAX_REQUEST: u64 = 64;
    const MAX_REPLY: u64 = 64 * 1024;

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

    pub async fn serve(listener: UnixListener, store: Shared, address: String, reload: Reload) {
        let started = crate::status::unix_now();
        loop {
            let Ok((s, _)) = listener.accept().await else { continue };
            let (store, address, reload) = (store.clone(), address.clone(), reload.clone());
            tokio::spawn(async move {
                let _ = tokio::time::timeout(TIMEOUT, answer(s, &store, &address, started, &reload)).await;
            });
        }
    }

    async fn answer(
        s: UnixStream,
        store: &Shared,
        address: &str,
        started: u64,
        reload: &Reload,
    ) -> std::io::Result<()> {
        let (r, mut w) = s.into_split();
        let mut line = String::new();
        BufReader::new(r.take(MAX_REQUEST)).read_line(&mut line).await?;
        let reply = match line.trim() {
            "status" => toml::to_string(&current(store, address, started).await).map_err(std::io::Error::other)?,
            "reload" => {
                let reload = reload.clone();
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
        tokio::spawn(serve(l, store, "x.onion:7100".into(), on_reload));

        let s = status(dir.path()).await.unwrap();
        assert_eq!((s.address.as_str(), s.max_mailboxes), ("x.onion:7100", 4096));
        assert_eq!(reload(dir.path()).await.unwrap(), "max_total_mib 256 → 512");
        assert_eq!(reload(dir.path()).await.unwrap_err().to_string(), "bad config");
        assert!(imp::request(dir.path(), "nonsense").await.unwrap().starts_with("error"));

        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(socket_path(dir.path())).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        // No relay there.
        assert!(status(&dir.path().join("none")).await.is_err());
    }
}
