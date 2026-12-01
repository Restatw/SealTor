//! Startup shared by the desktop front ends (`sealtor` CLI, `sealtor-tui`):
//! choosing the database secret (passphrase or OS key store), bootstrapping
//! Tor, and small display helpers. No user interface lives here.

use anyhow::{Context, Result, bail};
use sealtor_core::DbSecret;
use sealtor_transport::Transport;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Virtual port of the client onion service.
pub const ONION_PORT: u16 = 7000;

/// Marks a data dir whose database key lives in the OS key store; holds the entry name.
pub const KEYSTORE_MARKER: &str = "sealtor.keystore";
const KEYSTORE_SERVICE: &str = "SealTor";

/// Default log filter. Arti's own warnings (e.g. a single HSDir rejecting an
/// upload) are routine on the live network and would flood the screen.
pub const LOG_FILTER: &str =
    "warn,tor_hsservice=error,tor_dirmgr=error,tor_guardmgr=error,tor_circmgr=error,tor_proto=error";

/// Bootstraps Arti for `data_dir`. `progress` receives (percent, description).
#[cfg(feature = "tor")]
pub async fn bootstrap_tor(
    data_dir: &Path,
    arti_config: Option<PathBuf>,
    progress: impl Fn(u8, String) + Send + 'static,
) -> Result<Arc<dyn Transport>> {
    use sealtor_transport::arti::{ArtiConfig, ArtiTransport};
    let t = ArtiTransport::bootstrap(
        ArtiConfig {
            state_dir: data_dir.join("tor").join("state"),
            cache_dir: data_dir.join("tor").join("cache"),
            nickname: "sealtor".into(),
            port: ONION_PORT,
            extra_config: arti_config,
        },
        progress,
    )
    .await
    .context("Tor bootstrap failed")?;
    Ok(Arc::new(t))
}

#[cfg(not(feature = "tor"))]
pub async fn bootstrap_tor(
    _data_dir: &Path,
    _arti_config: Option<PathBuf>,
    _progress: impl Fn(u8, String) + Send + 'static,
) -> Result<Arc<dyn Transport>> {
    bail!("this build has no Tor support; rebuild with `--features tor` or use --transport tcp")
}

/// `given`, or asks on the terminal (twice if `confirm`).
pub fn prompt_passphrase(given: Option<&String>, label: &str, confirm: bool) -> Result<String> {
    if let Some(p) = given {
        return Ok(p.clone());
    }
    let p = rpassword::prompt_password(format!("{label}: "))?;
    if confirm && rpassword::prompt_password(format!("Repeat {}: ", label.to_lowercase()))? != p {
        bail!("passphrases do not match");
    }
    if p.is_empty() {
        bail!("empty passphrase");
    }
    Ok(p)
}

/// Whether `data_dir` is unlocked by the OS key store (created with `--keystore`).
pub fn uses_keystore(data_dir: &Path) -> bool {
    data_dir.join(KEYSTORE_MARKER).exists()
}

#[cfg(feature = "os-keystore")]
fn os_keystore() -> sealtor_platform::OsKeyStore {
    sealtor_platform::OsKeyStore::new(KEYSTORE_SERVICE)
}

/// Creates a random database key in the OS key store for `data_dir`.
#[cfg(feature = "os-keystore")]
pub fn new_keystore_secret(data_dir: &Path) -> Result<DbSecret> {
    use rand_core::RngCore;
    use sealtor_platform::KeyStore;
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(key.as_mut());
    let name = format!("database key {}", data_dir.display());
    os_keystore()
        .set(&name, key.as_ref())
        .context("cannot store the key in the OS key store")?;
    std::fs::create_dir_all(data_dir)?;
    std::fs::write(data_dir.join(KEYSTORE_MARKER), &name)?;
    Ok(DbSecret::RawKey(key))
}

#[cfg(not(feature = "os-keystore"))]
pub fn new_keystore_secret(_: &Path) -> Result<DbSecret> {
    let _ = KEYSTORE_SERVICE;
    bail!("this build has no OS key store support")
}

#[cfg(feature = "os-keystore")]
fn keystore_secret(name: &str) -> Result<DbSecret> {
    use sealtor_platform::KeyStore;
    let bytes = zeroize::Zeroizing::new(
        os_keystore()
            .get(name)
            .context("cannot read the OS key store")?
            .with_context(|| format!("database key \"{name}\" is missing from the OS key store"))?,
    );
    let key: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .context("stored database key has the wrong length")?;
    Ok(DbSecret::RawKey(zeroize::Zeroizing::new(key)))
}

#[cfg(not(feature = "os-keystore"))]
fn keystore_secret(_: &str) -> Result<DbSecret> {
    bail!("this database uses the OS key store, but this build has no support for it")
}

/// The database secret: from the OS key store if the data dir was created
/// with `--keystore`, otherwise the passphrase (`given` or prompted).
pub fn secret(data_dir: &Path, given: Option<&String>, confirm: bool) -> Result<DbSecret> {
    if let Ok(name) = std::fs::read_to_string(data_dir.join(KEYSTORE_MARKER)) {
        return keystore_secret(name.trim());
    }
    Ok(DbSecret::passphrase(prompt_passphrase(given, "Passphrase", confirm)?))
}

/// Strips control characters from text that came from the network, so a peer
/// cannot inject terminal escape sequences.
pub fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// `HH:MM:SS` (UTC) of a unix time in milliseconds.
pub fn fmt_time(ms: u64) -> String {
    let secs = ms / 1000;
    format!("{:02}:{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_escapes() {
        assert_eq!(clean("hi\x1b[2Jthere\n"), "hi[2Jthere");
        assert_eq!(clean("你好"), "你好");
    }

    #[test]
    fn time_format() {
        assert_eq!(fmt_time(0), "00:00:00");
        assert_eq!(fmt_time(((25 * 3600) + 61) * 1000), "01:01:01");
    }
}
