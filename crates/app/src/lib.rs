//! Startup shared by the desktop front ends (`sealtor` CLI, `sealtor-tui`):
//! choosing the database secret (passphrase or OS key store), bootstrapping
//! Tor, and small display helpers. No user interface lives here.

use anyhow::{Context, Result, bail};
use sealtor_api::{AppEvent, Profiles};
use sealtor_core::DbSecret;
use sealtor_transport::{LazyTransport, TcpTransport, Transport};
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

/// How to bring the network up.
pub struct NetConfig {
    pub data_dir: PathBuf,
    /// Tor onion services; otherwise plain TCP (development only).
    pub tor: bool,
    /// TCP: bind address of the inbound listener.
    pub listen: String,
    /// TCP: address advertised to peers.
    pub advertise: Option<String>,
    /// Relay to keep a mailbox on (added if missing).
    pub relay: Option<String>,
    /// Extra Arti config (TOML).
    pub arti_config: Option<PathBuf>,
}

/// Tor (or TCP), then the relay, then [`sealtor_core::Core::start`] for the
/// main account and then for its personas; progress and the outcome go out as
/// [`AppEvent`]s on the main account. `lazy` must be the transport the cores
/// were opened with.
pub async fn start_network(profiles: &Arc<Profiles>, lazy: &LazyTransport, cfg: NetConfig) -> Result<()> {
    let local = profiles.main();
    let res: Result<()> = async {
        if cfg.tor {
            let l = local.clone();
            let t = bootstrap_tor(&cfg.data_dir, cfg.arti_config, move |pct, what| {
                l.emit(AppEvent::TorProgress { pct, what })
            })
            .await?;
            lazy.set(t);
            local.emit(AppEvent::TorReady);
        } else {
            lazy.set(Arc::new(TcpTransport::new(cfg.listen, cfg.advertise)));
        }
        if let Some(r) = cfg.relay
            && local.core().add_relay(&r).await?
        {
            local.emit(AppEvent::MailboxCreated { relay: r });
        }
        local.core().start().await?;
        local.emit(AppEvent::Started);
        profiles.start_personas().await;
        Ok(())
    }
    .await;
    if let Err(e) = &res {
        local.emit(AppEvent::NetFailed(format!("{e:#}")));
    }
    res
}

/// A `/fast …` command, as typed in the CLI or the TUI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FastCmd {
    /// `/fast`: settings and open sessions.
    Show,
    /// `/fast on|off`: the master switch.
    Master(bool),
    /// `/fast <option> on|off`: one option, globally.
    Option(sealtor_core::FastOption, bool),
    /// `/fast connect <name>`.
    Connect(String),
    /// `/fast <name>`: a contact's settings.
    Contact(String),
    /// `/fast <name> <option> on|off|inherit`.
    ContactSet(String, sealtor_core::FastOption, sealtor_core::FastOverride),
}

/// Parses the arguments of `/fast`. Option names win over contact names.
pub fn parse_fast(rest: &str) -> Option<FastCmd> {
    use sealtor_core::{FastOption, FastOverride};
    let on_off = |s: &str| match s {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    };
    let words: Vec<&str> = rest.split_whitespace().collect();
    Some(match words.as_slice() {
        [] => FastCmd::Show,
        [v] if on_off(v).is_some() => FastCmd::Master(on_off(v)?),
        ["connect", name] => FastCmd::Connect((*name).to_owned()),
        [o, v] if FastOption::parse(o).is_some() => FastCmd::Option(FastOption::parse(o)?, on_off(v)?),
        [name] => FastCmd::Contact((*name).to_owned()),
        [name, o, v] => {
            let value = match *v {
                "on" => FastOverride::On,
                "off" => FastOverride::Off,
                "inherit" => FastOverride::Inherit,
                _ => return None,
            };
            FastCmd::ContactSet((*name).to_owned(), FastOption::parse(o)?, value)
        }
        _ => return None,
    })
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

/// A size for people: `512 B`, `48.0 KB`, `1.2 MB` (powers of 1024).
pub fn human_size(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

/// A path the user typed or pasted (terminals paste dropped files in many
/// forms): surrounding quotes removed, `file://` dropped, `\ ` unescaped
/// (not on Windows) and a leading `~` expanded.
pub fn user_path(s: &str) -> PathBuf {
    let mut s = s.trim();
    for q in ['\'', '"'] {
        if s.len() >= 2 && s.starts_with(q) && s.ends_with(q) {
            s = &s[1..s.len() - 1];
        }
    }
    let s = s.strip_prefix("file://").unwrap_or(s);
    let s = if cfg!(windows) {
        s.to_owned()
    } else {
        s.replace("\\ ", " ")
    };
    match (s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")), home_dir()) {
        (Some(rest), Some(home)) => home.join(rest),
        _ if s == "~" => home_dir().unwrap_or_else(|| PathBuf::from(s)),
        _ => PathBuf::from(s),
    }
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|h| !h.is_empty())
        .map(PathBuf::from)
}

/// Where received files are saved by default: `~/Downloads` if it exists,
/// otherwise the current directory.
pub fn download_dir() -> PathBuf {
    home_dir()
        .map(|h| h.join("Downloads"))
        .filter(|d| d.is_dir())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Writes a received file and returns where. `dest` is a folder (the file goes
/// in under its own name) or a file path; `None` is [`download_dir`]. Never
/// overwrites: `name (1).ext`, `name (2).ext`, ... are tried instead.
pub fn save_file(dest: Option<&Path>, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
    use std::io::Write;
    let target = match dest {
        Some(d) if !d.is_dir() => d.to_path_buf(),
        Some(d) => d.join(sealtor_core::clean_name(name)),
        None => download_dir().join(sealtor_core::clean_name(name)),
    };
    let (stem, ext) = match (target.file_stem(), target.extension()) {
        (Some(s), Some(e)) => (s.to_string_lossy().into_owned(), format!(".{}", e.to_string_lossy())),
        (Some(s), None) => (s.to_string_lossy().into_owned(), String::new()),
        _ => ("file".to_owned(), String::new()),
    };
    for i in 0..1000 {
        let path = if i == 0 {
            target.clone()
        } else {
            target.with_file_name(format!("{stem} ({i}){ext}"))
        };
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(mut f) => {
                f.write_all(data)?;
                f.sync_all()?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "too many files with that name",
    ))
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
    fn parses_fast_commands() {
        use sealtor_core::{FastOption, FastOverride};
        assert_eq!(parse_fast(""), Some(FastCmd::Show));
        assert_eq!(parse_fast("on"), Some(FastCmd::Master(true)));
        assert_eq!(parse_fast("lan off"), Some(FastCmd::Option(FastOption::Lan, false)));
        assert_eq!(parse_fast("connect bob"), Some(FastCmd::Connect("bob".into())));
        assert_eq!(parse_fast("bob"), Some(FastCmd::Contact("bob".into())));
        assert_eq!(
            parse_fast("bob direct inherit"),
            Some(FastCmd::ContactSet(
                "bob".into(),
                FastOption::Direct,
                FastOverride::Inherit
            ))
        );
        assert_eq!(parse_fast("lan maybe"), None);
        assert_eq!(parse_fast("bob nonsense on"), None);
    }

    #[test]
    fn clean_strips_escapes() {
        assert_eq!(clean("hi\x1b[2Jthere\n"), "hi[2Jthere");
        assert_eq!(clean("你好"), "你好");
    }

    #[test]
    fn sizes_and_paths() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(48 * 1024), "48.0 KB");
        assert_eq!(human_size(1_258_291), "1.2 MB");
        assert_eq!(user_path("'/tmp/a b.png'"), PathBuf::from("/tmp/a b.png"));
        assert_eq!(user_path("file:///tmp/x"), PathBuf::from("/tmp/x"));
        #[cfg(unix)]
        assert_eq!(user_path("/tmp/a\\ b"), PathBuf::from("/tmp/a b"));
    }

    #[test]
    fn saving_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let a = save_file(Some(dir.path()), "../r.txt", b"1").unwrap();
        let b = save_file(Some(dir.path()), "r.txt", b"2").unwrap();
        assert_eq!(a, dir.path().join("r.txt"));
        assert_eq!(b, dir.path().join("r (1).txt"));
        let c = save_file(Some(&dir.path().join("named.bin")), "ignored", b"3").unwrap();
        assert_eq!(c, dir.path().join("named.bin"));
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
        assert_eq!(std::fs::read(&b).unwrap(), b"2");
    }

    #[test]
    fn time_format() {
        assert_eq!(fmt_time(0), "00:00:00");
        assert_eq!(fmt_time(((25 * 3600) + 61) * 1000), "01:01:01");
    }
}
