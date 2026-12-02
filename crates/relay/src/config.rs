//! Settings: command line, then the config file, then defaults.
//!
//! The config file (`relay.toml`) holds no secret: only the path of the key
//! file. Relative paths in it are relative to the file's directory.

use anyhow::{Context, bail};
use clap::{Args, ValueEnum};
use sealtor_relay::Limits;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CONFIG_NAME: &str = "relay.toml";
pub const KEY_NAME: &str = "relay_hs_key";
/// Default file of a private relay's access code, next to the config file.
pub const ACCESS_CODE_NAME: &str = "relay_access_code";

/// Who may open mailboxes here (deposits into existing ones are always open).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessMode {
    /// Anyone.
    #[default]
    Open,
    /// Only with the access code (`sealtor-relay code`).
    Code,
}
pub const DEFAULT_STATE_DIR: &str = "/var/lib/sealtor-relay";

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Tor,
    /// Plain TCP — development only.
    Tcp,
}

/// Options of `run` (also accepted without a subcommand).
#[derive(Args, Debug, Default, Clone)]
pub struct RunArgs {
    /// Config file. Default: /etc/sealtor-relay/relay.toml, then
    /// ~/.config/sealtor-relay/relay.toml, if present.
    #[arg(long, short = 'c', env = "SEALTOR_RELAY_CONFIG")]
    pub config: Option<PathBuf>,
    #[arg(long, env = "SEALTOR_RELAY_TRANSPORT", value_enum)]
    pub transport: Option<TransportKind>,
    /// TCP bind address (tcp transport only). Default 0.0.0.0:7100.
    #[arg(long, env = "SEALTOR_RELAY_LISTEN")]
    pub listen: Option<String>,
    /// File holding the hex onion identity key (tor transport).
    #[arg(long, env = "SEALTOR_RELAY_HS_KEY_FILE")]
    pub hs_key_file: Option<PathBuf>,
    /// Hex onion identity key; prefer --hs-key-file (env vars show up in `docker inspect`).
    #[arg(long, env = "SEALTOR_RELAY_HS_KEY", hide_env_values = true)]
    pub hs_key: Option<String>,
    /// Tor state/cache and status directory. Must be RAM-backed (tmpfs).
    /// Default /var/lib/sealtor-relay.
    #[arg(long, env = "SEALTOR_RELAY_STATE_DIR")]
    pub state_dir: Option<PathBuf>,
    /// Extra Arti config (TOML), e.g. a private test network's `arti.toml`.
    #[arg(long, env = "SEALTOR_ARTI_CONFIG")]
    pub arti_config: Option<PathBuf>,
    /// Blob time-to-live in seconds. Default 7 days.
    #[arg(long)]
    pub ttl_secs: Option<u64>,
    /// Total memory budget for stored blobs, in MiB. Default 256.
    #[arg(long)]
    pub max_total_mib: Option<usize>,
    /// Most one mailbox may hold, in MiB. Default 32.
    #[arg(long)]
    pub max_mailbox_mib: Option<usize>,
    /// Who may open mailboxes: open (anyone) or code (only with the access
    /// code from `sealtor-relay code`). Default open.
    #[arg(long, value_enum)]
    pub access: Option<AccessMode>,
    /// File holding the access code. Default: relay_access_code next to the
    /// config file.
    #[arg(long)]
    pub access_code_file: Option<PathBuf>,
    /// Space every mailbox keeps even when others fill the relay, in KiB.
    /// Half of the memory budget is reserved for these, which sets how many
    /// mailboxes the relay accepts. Default 32.
    #[arg(long)]
    pub mailbox_floor_kib: Option<usize>,
}

/// The config file. Every field is optional.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hs_key_file: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub arti_config: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_total_mib: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_mailbox_mib: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mailbox_floor_kib: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access: Option<AccessMode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_code_file: Option<PathBuf>,
}

impl FileConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        let mut c: Self = toml::from_str(&text).with_context(|| format!("{}", path.display()))?;
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [
            &mut c.hs_key_file,
            &mut c.state_dir,
            &mut c.arti_config,
            &mut c.access_code_file,
        ]
        .into_iter()
        .flatten()
        {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        Ok(c)
    }
}

/// Where `init` puts things and `run` / `status` look for the config:
/// /etc/sealtor-relay for root, ~/.config/sealtor-relay otherwise.
pub fn default_dir() -> PathBuf {
    if is_root() {
        return PathBuf::from("/etc/sealtor-relay");
    }
    user_config_dir().join("sealtor-relay")
}

fn user_config_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("XDG_CONFIG_HOME").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    std::env::var_os("HOME")
        .map(|h| PathBuf::from(h).join(".config"))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn is_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no arguments and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The config file to use: the given one (must exist), else the first
/// default location that exists.
pub fn find_config(given: Option<&Path>) -> anyhow::Result<Option<PathBuf>> {
    if let Some(p) = given {
        if !p.is_file() {
            bail!("config file {} not found", p.display());
        }
        return Ok(Some(p.to_path_buf()));
    }
    let candidates = [
        PathBuf::from("/etc/sealtor-relay").join(CONFIG_NAME),
        user_config_dir().join("sealtor-relay").join(CONFIG_NAME),
    ];
    Ok(candidates.into_iter().find(|p| p.is_file()))
}

/// Everything `run` needs, resolved.
#[derive(Debug)]
pub struct Settings {
    pub config_file: Option<PathBuf>,
    pub transport: TransportKind,
    pub listen: String,
    pub hs_key_file: Option<PathBuf>,
    pub hs_key: Option<String>,
    pub state_dir: PathBuf,
    pub arti_config: Option<PathBuf>,
    pub ttl_secs: u64,
    pub max_total_mib: usize,
    pub max_mailbox_mib: usize,
    pub mailbox_floor_kib: usize,
    pub access: AccessMode,
    pub access_code_file: PathBuf,
}

impl Settings {
    pub fn resolve(a: &RunArgs) -> anyhow::Result<Self> {
        let config_file = find_config(a.config.as_deref())?;
        let f = match &config_file {
            Some(p) => FileConfig::load(p)?,
            None => FileConfig::default(),
        };
        Ok(Self {
            transport: a.transport.or(f.transport).unwrap_or(TransportKind::Tor),
            listen: a.listen.clone().or(f.listen).unwrap_or_else(|| "0.0.0.0:7100".into()),
            hs_key_file: a.hs_key_file.clone().or(f.hs_key_file),
            hs_key: a.hs_key.clone(),
            state_dir: a
                .state_dir
                .clone()
                .or(f.state_dir)
                .unwrap_or_else(|| DEFAULT_STATE_DIR.into()),
            arti_config: a.arti_config.clone().or(f.arti_config),
            ttl_secs: a.ttl_secs.or(f.ttl_secs).unwrap_or(7 * 24 * 3600),
            max_total_mib: a.max_total_mib.or(f.max_total_mib).unwrap_or(256),
            max_mailbox_mib: a.max_mailbox_mib.or(f.max_mailbox_mib).unwrap_or(32),
            mailbox_floor_kib: a.mailbox_floor_kib.or(f.mailbox_floor_kib).unwrap_or(32),
            access: a.access.or(f.access).unwrap_or_default(),
            access_code_file: a.access_code_file.clone().or(f.access_code_file).unwrap_or_else(|| {
                config_file
                    .as_deref()
                    .and_then(Path::parent)
                    .map(Path::to_path_buf)
                    .unwrap_or_else(default_dir)
                    .join(ACCESS_CODE_NAME)
            }),
            config_file,
        })
    }

    /// The access code of a private relay (`None`: open).
    pub fn access_code(&self) -> anyhow::Result<Option<sealtor_proto::AccessCode>> {
        if self.access == AccessMode::Open {
            return Ok(None);
        }
        let path = &self.access_code_file;
        let text = std::fs::read_to_string(path).with_context(|| {
            format!(
                "access = \"code\" but there is no access code in {} yet: run `sealtor-relay code`",
                path.display()
            )
        })?;
        sealtor_proto::parse_access_code(&text)
            .map(Some)
            .with_context(|| format!("{} does not hold an access code", path.display()))
    }

    /// Store limits: half the memory goes to mailbox floors.
    pub fn limits(&self) -> anyhow::Result<Limits> {
        let total = self.max_total_mib * 1024 * 1024;
        let floor = self.mailbox_floor_kib * 1024;
        if floor == 0 || total == 0 {
            bail!("max_total_mib and mailbox_floor_kib must be above 0");
        }
        let max_mailboxes = (total / 2 / floor).min(100_000);
        if max_mailboxes == 0 {
            bail!("mailbox_floor_kib is too large for max_total_mib");
        }
        Ok(Limits {
            access: self.access_code()?,
            ttl: Duration::from_secs(self.ttl_secs),
            max_total_bytes: total,
            max_mailbox_bytes: self.max_mailbox_mib * 1024 * 1024,
            floor,
            max_mailboxes,
            ..Limits::default()
        })
    }
}

/// Whether `path` (or, if missing, its nearest existing parent) is on a
/// RAM-backed filesystem. `None` when this cannot be told.
pub fn on_ram_fs(path: &Path) -> Option<bool> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let existing = path.ancestors().find(|p| p.exists())?;
        let c = std::ffi::CString::new(existing.as_os_str().as_bytes()).ok()?;
        // SAFETY: statfs writes into the zeroed struct we pass; c is a valid C string.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut st) } != 0 {
            return None;
        }
        const TMPFS: u32 = 0x0102_1994;
        const RAMFS: u32 = 0x8584_58f6;
        let kind = st.f_type as u32;
        Some(kind == TMPFS || kind == RAMFS)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line_beats_file_beats_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_NAME);
        std::fs::write(
            &path,
            "hs_key_file = \"relay_hs_key\"\nstate_dir = \"/run/x\"\nmax_total_mib = 512\nmailbox_floor_kib = 64\n",
        )
        .unwrap();
        let args = RunArgs {
            config: Some(path.clone()),
            max_total_mib: Some(1024),
            ..Default::default()
        };
        let s = Settings::resolve(&args).unwrap();
        assert_eq!(s.hs_key_file, Some(dir.path().join(KEY_NAME)), "relative to the file");
        assert_eq!(s.state_dir, PathBuf::from("/run/x"));
        assert_eq!(
            (s.max_total_mib, s.mailbox_floor_kib, s.max_mailbox_mib),
            (1024, 64, 32)
        );
        assert_eq!(s.limits().unwrap().max_mailboxes, 1024 * 1024 / 2 / 64);
        assert_eq!(s.transport, TransportKind::Tor);

        std::fs::write(&path, "max_total = 1\n").unwrap();
        assert!(Settings::resolve(&args).is_err(), "unknown keys are refused");
        let missing = RunArgs {
            config: Some(dir.path().join("nope.toml")),
            ..Default::default()
        };
        assert!(Settings::resolve(&missing).is_err());
    }

    #[test]
    fn private_relays_read_their_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG_NAME);
        std::fs::write(&path, "access = \"code\"\n").unwrap();
        let args = RunArgs {
            config: Some(path),
            ..Default::default()
        };
        let s = Settings::resolve(&args).unwrap();
        assert_eq!(s.access, AccessMode::Code);
        assert_eq!(
            s.access_code_file,
            dir.path().join(ACCESS_CODE_NAME),
            "next to the config"
        );
        assert!(s.limits().is_err(), "no code yet");
        std::fs::write(&s.access_code_file, sealtor_proto::access_code_text(&[3; 16])).unwrap();
        assert_eq!(s.limits().unwrap().access, Some([3; 16]));
        std::fs::write(&s.access_code_file, "garbage").unwrap();
        assert!(s.limits().is_err());
    }

    #[test]
    fn limits_follow_the_memory_budget() {
        let s = |total, floor| Settings {
            config_file: None,
            transport: TransportKind::Tcp,
            listen: String::new(),
            hs_key_file: None,
            hs_key: None,
            state_dir: PathBuf::new(),
            arti_config: None,
            ttl_secs: 1,
            max_total_mib: total,
            max_mailbox_mib: 32,
            mailbox_floor_kib: floor,
            access: AccessMode::Open,
            access_code_file: PathBuf::new(),
        };
        let l = s(256, 32).limits().unwrap();
        assert_eq!(l.max_mailboxes, 4096);
        assert_eq!(l.shared_budget(), 128 * 1024 * 1024);
        assert_eq!(s(1 << 20, 1).limits().unwrap().max_mailboxes, 100_000);
        assert!(s(1, 1024).limits().is_err());
        assert!(s(256, 0).limits().is_err());
    }

    #[test]
    fn the_file_round_trips() {
        let c = FileConfig {
            hs_key_file: Some("/etc/sealtor-relay/relay_hs_key".into()),
            max_total_mib: Some(256),
            ..Default::default()
        };
        let text = toml::to_string(&c).unwrap();
        assert_eq!(toml::from_str::<FileConfig>(&text).unwrap(), c);
    }
}
