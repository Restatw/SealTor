//! Long-running soak test on the public Tor network.
//!
//! Two devices (Alice: full mode; Bob: mobile mode behind a relay mailbox if
//! `--relay` is given, else full mode) live in one process and play
//! ping-pong forever: every `--interval` seconds Alice sends a numbered ping,
//! Bob answers. Each round appends one CSV line:
//!
//! ```text
//! unix_ms,seq,ping_ms,pong_ms,rss_kib
//! ```
//! (`ping_ms` / `pong_ms` empty = not delivered within `--timeout`).
//! Data dirs persist, so restarting the process also tests restarts,
//! fallback-key rotation, outbox recovery and so on over days or weeks.
//!
//!   docker compose --profile soak up -d soak      (see docker-compose.yml)
//!   cargo run --release --example soak -- --data-dir /tmp/soak --relay <relay.onion:7100>

use sealtor_core::{Core, CoreConfig, DbSecret, Event, Mode};
use sealtor_transport::arti::{ArtiConfig, ArtiTransport};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc::UnboundedReceiver;

struct Args {
    data_dir: PathBuf,
    relay: Option<String>,
    interval: Duration,
    timeout: Duration,
    out: PathBuf,
}

fn args() -> Args {
    let mut a = Args {
        data_dir: PathBuf::from("soak-data"),
        relay: None,
        interval: Duration::from_secs(300),
        timeout: Duration::from_secs(600),
        out: PathBuf::new(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(flag) = it.next() {
        let mut val = || it.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--data-dir" => a.data_dir = val().into(),
            "--relay" => a.relay = Some(val()),
            "--interval" => a.interval = Duration::from_secs(val().parse().expect("seconds")),
            "--timeout" => a.timeout = Duration::from_secs(val().parse().expect("seconds")),
            "--out" => a.out = val().into(),
            other => panic!("unknown flag {other}"),
        }
    }
    if a.out.as_os_str().is_empty() {
        a.out = a.data_dir.join("soak.csv");
    }
    a
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/statm")
        .ok()
        .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
        .map(|pages| pages * 4)
        .unwrap_or(0)
}

async fn device(dir: &Path, name: &str, mode: Mode) -> (Core, UnboundedReceiver<Event>) {
    let secret = DbSecret::passphrase("soak-test-only");
    if !Core::is_initialized(dir) {
        Core::init(dir, &secret, name).expect("init");
    }
    let transport = ArtiTransport::bootstrap(
        ArtiConfig {
            state_dir: dir.join("tor/state"),
            cache_dir: dir.join("tor/cache"),
            nickname: format!("soak-{name}"),
            port: 7000,
            extra_config: ArtiConfig::extra_config_from_env(),
        },
        {
            let name = name.to_owned();
            move |pct, _| eprintln!("[{name}] tor {pct}%")
        },
    )
    .await
    .expect("tor bootstrap");
    Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret,
        transport: Arc::new(transport),
        mode,
    })
    .expect("open")
}

/// Waits for a received message with exactly `body`; returns how long it took.
async fn received(rx: &mut UnboundedReceiver<Event>, body: &str, timeout: Duration) -> Option<Duration> {
    let start = Instant::now();
    tokio::time::timeout(timeout, async {
        while let Some(e) = rx.recv().await {
            match e {
                Event::MessageReceived { body: b, .. } if b == body => return Some(start.elapsed()),
                Event::Warning(w) => eprintln!("warning: {w}"),
                _ => {}
            }
        }
        None
    })
    .await
    .ok()
    .flatten()
}

#[tokio::main]
async fn main() {
    let a = args();
    std::fs::create_dir_all(&a.data_dir).unwrap();
    let bob_mode = if a.relay.is_some() { Mode::Mobile } else { Mode::Full };
    let (alice, mut arx) = device(&a.data_dir.join("alice"), "alice", Mode::Full).await;
    let (bob, mut brx) = device(&a.data_dir.join("bob"), "bob", bob_mode).await;
    if let Some(r) = &a.relay {
        bob.add_relay(r).await.unwrap();
    }
    alice.start().await.unwrap();
    bob.start().await.unwrap();
    if alice.contacts().await.unwrap().is_empty() {
        eprintln!("pairing (first run)");
        alice.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();
    }

    let new_file = !a.out.exists();
    let mut csv = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&a.out)
        .unwrap();
    if new_file {
        writeln!(csv, "unix_ms,seq,ping_ms,pong_ms,rss_kib").unwrap();
    }
    let (mut rounds, mut lost) = (0u64, 0u64);
    // Continue numbering across restarts (one CSV line per earlier round).
    let first = std::fs::read_to_string(&a.out)
        .map(|t| t.lines().count().saturating_sub(1) as u64)
        .unwrap_or(0);
    let mut seq = first;
    loop {
        let started = now_ms();
        let ping = format!("ping {seq} {started}");
        alice.send("bob", &ping).await.unwrap();
        let ping_ms = received(&mut brx, &ping, a.timeout).await;
        let pong_ms = match ping_ms {
            Some(_) => {
                let pong = format!("pong {seq}");
                let back = bob.contacts().await.unwrap()[0].name.clone();
                bob.send(&back, &pong).await.unwrap();
                received(&mut arx, &pong, a.timeout).await
            }
            None => None,
        };
        let ms = |d: Option<Duration>| d.map(|d| d.as_millis().to_string()).unwrap_or_default();
        writeln!(csv, "{started},{seq},{},{},{}", ms(ping_ms), ms(pong_ms), rss_kib()).unwrap();
        csv.flush().unwrap();
        rounds += 1;
        lost += u64::from(ping_ms.is_none() || pong_ms.is_none());
        eprintln!(
            "round {seq}: ping {} ms, pong {} ms, rss {} KiB ({lost}/{rounds} rounds incomplete)",
            ms(ping_ms),
            ms(pong_ms),
            rss_kib()
        );
        seq += 1;
        tokio::time::sleep(a.interval).await;
    }
}
