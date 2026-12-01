//! sealtor-relay: memory-only mailbox relay.
//!
//! Operational rules:
//! - never write user data to disk; Tor state goes to a tmpfs (`--state-dir`),
//! - the onion identity key is injected (file or env), never generated into storage,
//! - logs go to stdout only and never contain mailbox ids.
//!
//! Generate a key once:  `sealtor-relay --keygen > relay_hs_key`
//! (prints the hex key on stdout and the resulting .onion address on stderr).

use anyhow::{Context, bail};
use clap::{Parser, ValueEnum};
use sealtor_relay::{Limits, housekeeping, new_store, serve};
use sealtor_transport::{ServiceKey, TcpTransport, Transport};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Virtual port of the relay onion service.
const ONION_PORT: u16 = 7100;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum TransportKind {
    Tor,
    /// Plain TCP — development only.
    Tcp,
}

#[derive(Parser, Debug)]
#[command(version, about = "SealTor memory-only mailbox relay")]
struct Args {
    /// Print a new onion identity key (hex) and its address, then exit.
    #[arg(long)]
    keygen: bool,
    #[arg(long, env = "SEALTOR_RELAY_TRANSPORT", value_enum, default_value_t = TransportKind::Tor)]
    transport: TransportKind,
    /// TCP bind address (tcp transport only).
    #[arg(long, env = "SEALTOR_RELAY_LISTEN", default_value = "0.0.0.0:7100")]
    listen: String,
    /// File holding the hex onion identity key (tor transport).
    #[arg(long, env = "SEALTOR_RELAY_HS_KEY_FILE")]
    hs_key_file: Option<PathBuf>,
    /// Hex onion identity key; prefer --hs-key-file (env vars show up in `docker inspect`).
    #[arg(long, env = "SEALTOR_RELAY_HS_KEY", hide_env_values = true)]
    hs_key: Option<String>,
    /// Tor state/cache directory. Must be RAM-backed (tmpfs) in production.
    #[arg(long, env = "SEALTOR_RELAY_STATE_DIR", default_value = "/var/lib/sealtor-relay")]
    state_dir: PathBuf,
    /// Extra Arti config (TOML), e.g. a private test network's `arti.toml`.
    #[arg(long, env = "SEALTOR_ARTI_CONFIG")]
    arti_config: Option<PathBuf>,
    /// Blob time-to-live in seconds.
    #[arg(long, default_value_t = 7 * 24 * 3600)]
    ttl_secs: u64,
    /// Total memory budget for stored blobs, in MiB.
    #[arg(long, default_value_t = 256)]
    max_total_mib: usize,
    /// Most one mailbox may hold, in MiB.
    #[arg(long, default_value_t = 32)]
    max_mailbox_mib: usize,
    /// Space every mailbox keeps even when others fill the relay, in KiB.
    /// Half of --max-total-mib is reserved for these, which sets how many
    /// mailboxes the relay accepts.
    #[arg(long, default_value_t = 32)]
    mailbox_floor_kib: usize,
}

/// Store limits from the command line: half the memory goes to mailbox floors.
fn limits(args: &Args) -> anyhow::Result<Limits> {
    let total = args.max_total_mib * 1024 * 1024;
    let floor = args.mailbox_floor_kib * 1024;
    if floor == 0 || total == 0 {
        bail!("--max-total-mib and --mailbox-floor-kib must be above 0");
    }
    let max_mailboxes = (total / 2 / floor).min(100_000);
    if max_mailboxes == 0 {
        bail!("--mailbox-floor-kib is too large for --max-total-mib");
    }
    Ok(Limits {
        ttl: Duration::from_secs(args.ttl_secs),
        max_total_bytes: total,
        max_mailbox_bytes: args.max_mailbox_mib * 1024 * 1024,
        floor,
        max_mailboxes,
        ..Limits::default()
    })
}

fn parse_key(hex_key: &str) -> anyhow::Result<Zeroizing<ServiceKey>> {
    let bytes = Zeroizing::new(hex::decode(hex_key.trim()).context("onion key is not hex")?);
    let key: ServiceKey = bytes
        .as_slice()
        .try_into()
        .context("onion key must be 32 bytes (64 hex chars)")?;
    Ok(Zeroizing::new(key))
}

fn load_key(args: &Args) -> anyhow::Result<Zeroizing<ServiceKey>> {
    if let Some(path) = &args.hs_key_file {
        let text =
            Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?);
        return parse_key(&text);
    }
    if let Some(k) = &args.hs_key {
        return parse_key(k);
    }
    bail!("tor transport needs a fixed identity: pass --hs-key-file (generate one with --keygen)")
}

#[cfg(feature = "tor")]
async fn tor_transport(args: &Args) -> anyhow::Result<Arc<dyn Transport>> {
    use sealtor_transport::arti::{ArtiConfig, ArtiTransport};
    let t = ArtiTransport::bootstrap(
        ArtiConfig {
            state_dir: args.state_dir.join("state"),
            cache_dir: args.state_dir.join("cache"),
            nickname: "sealtor-relay".into(),
            port: ONION_PORT,
            extra_config: args.arti_config.clone(),
        },
        |pct, what| tracing::info!("tor {pct}%: {what}"),
    )
    .await
    .context("Tor bootstrap failed")?;
    Ok(Arc::new(t))
}

#[cfg(not(feature = "tor"))]
async fn tor_transport(_args: &Args) -> anyhow::Result<Arc<dyn Transport>> {
    bail!("built without Tor support; use --transport tcp")
}

#[cfg(feature = "tor")]
fn keygen() -> anyhow::Result<()> {
    use rand_core::RngCore;
    let mut key = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(key.as_mut());
    println!("{}", hex::encode(key.as_ref()));
    eprintln!("{}:{ONION_PORT}", sealtor_transport::arti::onion_hostname(&key));
    Ok(())
}

#[cfg(not(feature = "tor"))]
fn keygen() -> anyhow::Result<()> {
    bail!("built without Tor support")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if args.keygen {
        return keygen();
    }

    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    for step in sealtor_platform::harden_process() {
        tracing::warn!("hardening step failed: {step}");
    }

    let limits = limits(&args)?;
    tracing::info!(
        max_mailboxes = limits.max_mailboxes,
        floor_kib = args.mailbox_floor_kib,
        max_mailbox_mib = args.max_mailbox_mib,
        max_total_mib = args.max_total_mib,
        "relay limits"
    );
    let store = new_store(limits);
    tokio::spawn(housekeeping(store.clone(), Duration::from_secs(60)));

    let (transport, key): (Arc<dyn Transport>, Zeroizing<ServiceKey>) = match args.transport {
        TransportKind::Tcp => (
            Arc::new(TcpTransport::new(args.listen.clone(), None)),
            Zeroizing::new([0; 32]),
        ),
        TransportKind::Tor => {
            let key = load_key(&args)?;
            (tor_transport(&args).await?, key)
        }
    };
    let listener = transport.listen(&key).await?;
    drop(key);
    tracing::info!("relay listening on {}", listener.public_address());
    serve(listener, store).await?;
    Ok(())
}
