//! What a running relay reports through its admin socket: aggregate numbers
//! only, never a mailbox id.
#![cfg_attr(not(unix), allow(dead_code))]

use sealtor_relay::Shared;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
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
    /// A private relay (new mailboxes need the access code).
    #[serde(default)]
    pub private: bool,
    /// Wrong access codes, and new mailboxes asked for without one.
    #[serde(default)]
    pub refused_access: u64,
    /// How long mail is kept, and the most one mailbox may hold.
    #[serde(default)]
    pub ttl_secs: u64,
    #[serde(default)]
    pub max_mailbox_bytes: usize,
    /// `tor` or `tcp`.
    #[serde(default)]
    pub transport: String,
    /// The config file the relay read, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_file: Option<String>,
    /// The onion service, as Arti sees it (`None` over TCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_reachable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onion_problem: Option<String>,
    /// Tor state on a RAM-backed filesystem; swap on (`None`: unknown).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_dir_on_ram: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub swap: Option<bool>,
    /// A self-test is under way.
    #[serde(default)]
    pub self_test_running: bool,
    /// The last self-test (kept last: a TOML table).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub self_test: Option<crate::probe::SelfTest>,
}

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub async fn current(store: &Shared, address: &str, started_unix: u64) -> Status {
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
        private: l.access.is_some(),
        refused_access: c.access_refused,
        ttl_secs: l.ttl.as_secs(),
        max_mailbox_bytes: l.max_mailbox_bytes,
        transport: String::new(),
        config_file: None,
        onion_state: None,
        onion_reachable: None,
        onion_problem: None,
        state_dir_on_ram: None,
        swap: None,
        self_test_running: false,
        self_test: None,
    }
}

pub fn size(b: usize) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    if b >= 1024 * 1024 {
        format!("{:.1} MiB", b as f64 / MIB)
    } else {
        format!("{:.0} KiB", b as f64 / 1024.0)
    }
}

pub fn span(secs: u64) -> String {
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

/// Human-readable report.
pub fn report(s: &Status) -> String {
    let up = span(s.updated_unix.saturating_sub(s.started_unix));
    let mut out = format!("sealtor-relay {} — running, up {up}\n", s.version);
    out += &format!(
        "address      {}  ({})\n",
        s.address,
        if s.private {
            "private: new mailboxes need the access code"
        } else {
            "open"
        }
    );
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
    if s.private {
        out += &format!("access       {} refused (wrong or missing code)\n", s.refused_access);
    }
    if let Some(state) = &s.onion_state {
        out += &format!("onion        {state}\n");
    }
    match &s.self_test {
        Some(t) if t.ok => out += &format!("self-test    reachable ({:.1} s)\n", t.secs),
        Some(_) => {}
        None => out += "self-test    not run yet (sealtor-relay monitor, key t)\n",
    }
    for (sev, text) in s.warnings() {
        let tag = match sev {
            Severity::Problem => "problem",
            Severity::Warning => "warning",
            Severity::Note => "hint",
        };
        out += &format!("{tag:<13}{text}\n");
    }
    out
}

/// How serious a warning is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Note,
    Warning,
    Problem,
}

impl Status {
    /// What the operator should know, worst first.
    pub fn warnings(&self) -> Vec<(Severity, String)> {
        use Severity::*;
        let mut w = Vec::new();
        if self.transport == "tcp" {
            w.push((Warning, "plain TCP: not anonymous, for development only".to_string()));
        }
        if let Some(state) = &self.onion_state
            && self.onion_reachable == Some(false)
        {
            let why = self
                .onion_problem
                .as_deref()
                .map(|p| format!(": {p}"))
                .unwrap_or_default();
            w.push((Problem, format!("onion service {state}{why}")));
        }
        if let Some(t) = self.self_test.as_ref().filter(|t| !t.ok) {
            let e = t.error.as_deref().unwrap_or("failed");
            w.push((Problem, format!("self-test failed: {e}")));
        }
        if self.state_dir_on_ram == Some(false) {
            w.push((
                Warning,
                "the state directory is not on a RAM-backed filesystem: Tor state reaches the disk".into(),
            ));
        }
        if self.swap == Some(true) {
            w.push((
                Warning,
                "swap is on for the relay: stored mail could be written to disk (the service from `sealtor-relay init` turns it off)"
                    .into(),
            ));
        }
        let pct = |used: usize, max: usize| (used * 100).checked_div(max).unwrap_or(0);
        if pct(self.shared_bytes, self.shared_budget) >= 80 {
            w.push((Warning, "shared space is almost full: raise max_total_mib?".into()));
        }
        if pct(self.mailboxes, self.max_mailboxes) >= 90 {
            w.push((Warning, "almost no mailbox slots left: raise max_total_mib?".into()));
        }
        if pct(self.connections, self.max_connections) >= 90 {
            w.push((Warning, "connections are near the limit".into()));
        }
        if self.refused_relay_full > 0 || self.refused_new_mailbox > 0 {
            w.push((
                Note,
                "the relay was full at times since start: raise max_total_mib?".into(),
            ));
        }
        w.sort_by_key(|x| std::cmp::Reverse(x.0));
        w
    }

    pub fn refused(&self) -> u64 {
        self.refused_relay_full
            + self.refused_mailbox_full
            + self.refused_rate_limited
            + self.refused_unknown_mailbox
            + self.refused_too_large
            + self.refused_new_mailbox
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sealtor_relay::{Limits, new_store};
    use std::time::Instant;

    #[tokio::test]
    async fn status_round_trips_and_reports() {
        let store = new_store(Limits::default());
        store.lock().await.register([1; 16], Instant::now());
        let s = current(&store, "x.onion:7100", unix_now() - 3600).await;
        let back: Status = toml::from_str(&toml::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        let text = report(&back);
        assert!(text.contains("up 1h 0m"), "{text}");
        assert!(text.contains("1 / 4096"), "{text}");
        assert!(!text.contains("hint"));
        assert_eq!(back.refused(), 0);
    }
}
