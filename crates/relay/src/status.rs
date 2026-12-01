//! The status file: a running relay rewrites `<state dir>/status.toml` every
//! few seconds with aggregate numbers only (never a mailbox id), and
//! `sealtor-relay status` reads it.

use anyhow::Context;
use sealtor_relay::Shared;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const STATUS_NAME: &str = "status.toml";
/// How often a running relay rewrites its status.
const EVERY: Duration = Duration::from_secs(5);
/// Older than this, the relay is probably not running.
const STALE_SECS: u64 = 30;

#[derive(Debug, Serialize, Deserialize, PartialEq)]
pub struct Status {
    pub version: String,
    pub address: String,
    pub started_unix: u64,
    pub updated_unix: u64,
    pub mailboxes: usize,
    pub max_mailboxes: usize,
    pub bytes: usize,
    pub max_total_bytes: usize,
    pub shared_bytes: usize,
    pub shared_budget: usize,
    pub floor: usize,
    pub connections: usize,
    pub max_connections: usize,
    pub dropped_connections: u64,
    pub deposits: u64,
    pub fetches: u64,
    pub refused_relay_full: u64,
    pub refused_mailbox_full: u64,
    pub refused_rate_limited: u64,
    pub refused_unknown_mailbox: u64,
    pub refused_too_large: u64,
    pub refused_new_mailbox: u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn path(state_dir: &Path) -> PathBuf {
    state_dir.join(STATUS_NAME)
}

async fn current(store: &Shared, address: &str, started_unix: u64) -> Status {
    let s = store.lock().await;
    let (snap, l) = (s.snapshot(), s.limits().clone());
    drop(s);
    let (connections, dropped_connections, max_connections) = sealtor_relay::connections();
    let c = snap.counters;
    Status {
        version: env!("CARGO_PKG_VERSION").into(),
        address: address.into(),
        started_unix,
        updated_unix: unix_now(),
        mailboxes: snap.mailboxes,
        max_mailboxes: l.max_mailboxes,
        bytes: snap.bytes,
        max_total_bytes: l.max_total_bytes,
        shared_bytes: snap.shared_bytes,
        shared_budget: l.shared_budget(),
        floor: l.floor,
        connections,
        max_connections,
        dropped_connections,
        deposits: c.deposits,
        fetches: c.fetches,
        refused_relay_full: c.relay_full,
        refused_mailbox_full: c.mailbox_full,
        refused_rate_limited: c.rate_limited,
        refused_unknown_mailbox: c.unknown_mailbox,
        refused_too_large: c.too_large,
        refused_new_mailbox: c.new_mailbox_refused,
    }
}

/// Writes `text` to `path` atomically, readable by the owner only.
fn write_private(path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    std::io::Write::write_all(&mut o.open(&tmp)?, text.as_bytes())?;
    std::fs::rename(tmp, path)
}

/// Rewrites the status file forever.
pub async fn writer(store: Shared, state_dir: PathBuf, address: String) {
    let started = unix_now();
    let file = path(&state_dir);
    let mut tick = tokio::time::interval(EVERY);
    let mut warned = false;
    loop {
        tick.tick().await;
        let s = current(&store, &address, started).await;
        let r = toml::to_string(&s)
            .map_err(std::io::Error::other)
            .and_then(|t| write_private(&file, &t));
        if let Err(e) = r
            && !std::mem::replace(&mut warned, true)
        {
            tracing::warn!("cannot write {}: {e}", file.display());
        }
    }
}

pub fn read(state_dir: &Path) -> anyhow::Result<Status> {
    let p = path(state_dir);
    let text = std::fs::read_to_string(&p).with_context(|| {
        format!(
            "cannot read {} — is the relay running with state dir {}? (it may need sudo)",
            p.display(),
            state_dir.display()
        )
    })?;
    toml::from_str(&text).with_context(|| p.display().to_string())
}

fn size(b: usize) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    if b >= 1024 * 1024 {
        format!("{:.1} MiB", b as f64 / MIB)
    } else {
        format!("{:.0} KiB", b as f64 / 1024.0)
    }
}

fn span(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    match (d, h) {
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

fn bar(used: usize, max: usize) -> String {
    const W: usize = 20;
    let n = if max == 0 { 0 } else { (used * W).div_ceil(max).min(W) };
    format!("{}{}", "█".repeat(n), "░".repeat(W - n))
}

/// Human-readable report, and whether the relay looks alive.
pub fn report(s: &Status) -> (String, bool) {
    let now = unix_now();
    let age = now.saturating_sub(s.updated_unix);
    let alive = age <= STALE_SECS;
    let state = if alive {
        format!("running, up {}", span(now.saturating_sub(s.started_unix)))
    } else {
        format!("NOT RUNNING? last update {} ago", span(age))
    };
    let mut out = format!("sealtor-relay {} — {state}\n", s.version);
    out += &format!("address      {}\n", s.address);
    out += &format!(
        "mailboxes    {} {} / {}  (each keeps {} reserved)\n",
        bar(s.mailboxes, s.max_mailboxes),
        s.mailboxes,
        s.max_mailboxes,
        size(s.floor)
    );
    out += &format!(
        "shared       {} {} / {}  (total stored {} of {})\n",
        bar(s.shared_bytes, s.shared_budget),
        size(s.shared_bytes),
        size(s.shared_budget),
        size(s.bytes),
        size(s.max_total_bytes)
    );
    out += &format!(
        "connections  {} / {}  ({} dropped at the limit)\n",
        s.connections, s.max_connections, s.dropped_connections
    );
    out += &format!("since start  {} deposits, {} fetches\n", s.deposits, s.fetches);
    out += &format!(
        "refused      relay full {}, mailbox full {}, rate limited {}, unknown mailbox {}, too large {}, new mailbox {}\n",
        s.refused_relay_full,
        s.refused_mailbox_full,
        s.refused_rate_limited,
        s.refused_unknown_mailbox,
        s.refused_too_large,
        s.refused_new_mailbox
    );
    if s.refused_new_mailbox > 0 || s.refused_relay_full > 0 {
        out += "hint         the relay is full: raise max_total_mib if the machine has memory to spare\n";
    }
    (out, alive)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealtor_relay::{Limits, new_store};
    use std::time::Instant;

    #[tokio::test]
    async fn status_round_trips_and_reports() {
        let dir = tempfile::tempdir().unwrap();
        let store = new_store(Limits::default());
        store.lock().await.register([1; 16], Instant::now());
        let s = current(&store, "x.onion:7100", unix_now() - 3600).await;
        write_private(&path(dir.path()), &toml::to_string(&s).unwrap()).unwrap();
        let back = read(dir.path()).unwrap();
        assert_eq!(back, s);
        let (text, alive) = report(&back);
        assert!(alive);
        assert!(text.contains("up 1h 0m"), "{text}");
        assert!(text.contains("1 / 4096"), "{text}");

        let old = Status {
            updated_unix: unix_now() - 120,
            ..back
        };
        assert!(!report(&old).1);
        assert!(read(&dir.path().join("missing")).is_err());
    }
}
