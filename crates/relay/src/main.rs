//! sealtor-relay: memory-only mailbox relay.
//!
//! Operational rules:
//! - never write user data to disk; Tor state goes to a tmpfs (`--state-dir`),
//! - the onion identity key is injected (file or env), never generated into storage,
//! - logs go to stdout only and never contain mailbox ids.
//!
//! Quick start: `sealtor-relay init` (key, config file, systemd service),
//! then `sealtor-relay status`.

mod config;
mod setup;
mod status;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use config::{RunArgs, Settings, TransportKind, on_ram_fs};
use sealtor_relay::{housekeeping, new_store, serve};
use sealtor_transport::{ServiceKey, TcpTransport, Transport};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// Virtual port of the relay onion service.
pub const ONION_PORT: u16 = 7100;

#[derive(Parser, Debug)]
#[command(
    version,
    about = "SealTor memory-only mailbox relay",
    args_conflicts_with_subcommands = true,
    after_help = "Without a subcommand, runs the relay (same options as `run`).\n\
                  First time: `sealtor-relay init`."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// Print a new onion identity key (hex) and its address, then exit (same as `keygen`).
    #[arg(long)]
    keygen: bool,
    #[command(flatten)]
    run: RunArgs,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Set up a relay: onion key, config file and (as root) a systemd service.
    Init(setup::InitArgs),
    /// Run the relay.
    Run(RunArgs),
    /// Show the state of the running relay.
    Status {
        /// Config file (to find the state directory).
        #[arg(long, short = 'c', env = "SEALTOR_RELAY_CONFIG")]
        config: Option<PathBuf>,
        /// State directory of the relay (overrides the config file).
        #[arg(long, env = "SEALTOR_RELAY_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Print a new onion identity key (hex) on stdout and its address on stderr.
    Keygen,
}

fn parse_key(hex_key: &str) -> anyhow::Result<Zeroizing<ServiceKey>> {
    let bytes = Zeroizing::new(hex::decode(hex_key.trim()).context("onion key is not hex")?);
    let key: ServiceKey = bytes
        .as_slice()
        .try_into()
        .context("onion key must be 32 bytes (64 hex chars)")?;
    Ok(Zeroizing::new(key))
}

pub(crate) fn read_key_file(path: &Path) -> anyhow::Result<Zeroizing<ServiceKey>> {
    let text =
        Zeroizing::new(std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?);
    parse_key(&text)
}

fn load_key(s: &Settings) -> anyhow::Result<Zeroizing<ServiceKey>> {
    if let Some(path) = &s.hs_key_file {
        return read_key_file(path);
    }
    if let Some(k) = &s.hs_key {
        return parse_key(k);
    }
    bail!("tor transport needs a fixed identity: run `sealtor-relay init`, or pass --hs-key-file")
}

#[cfg(feature = "tor")]
pub(crate) fn new_key() -> anyhow::Result<Zeroizing<ServiceKey>> {
    use rand_core::RngCore;
    let mut key = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(key.as_mut());
    Ok(key)
}

#[cfg(feature = "tor")]
pub(crate) fn onion_address(key: &ServiceKey) -> anyhow::Result<String> {
    Ok(sealtor_transport::arti::onion_hostname(key))
}

#[cfg(not(feature = "tor"))]
pub(crate) fn new_key() -> anyhow::Result<Zeroizing<ServiceKey>> {
    bail!("built without Tor support")
}

#[cfg(not(feature = "tor"))]
pub(crate) fn onion_address(_key: &ServiceKey) -> anyhow::Result<String> {
    bail!("built without Tor support")
}

fn keygen() -> anyhow::Result<()> {
    let key = new_key()?;
    println!("{}", hex::encode(key.as_ref()));
    eprintln!("{}:{ONION_PORT}", onion_address(&key)?);
    Ok(())
}

#[cfg(feature = "tor")]
async fn tor_transport(s: &Settings) -> anyhow::Result<Arc<dyn Transport>> {
    use sealtor_transport::arti::{ArtiConfig, ArtiTransport};
    let t = ArtiTransport::bootstrap(
        ArtiConfig {
            state_dir: s.state_dir.join("state"),
            cache_dir: s.state_dir.join("cache"),
            nickname: "sealtor-relay".into(),
            port: ONION_PORT,
            extra_config: s.arti_config.clone(),
        },
        |pct, what| tracing::info!("tor {pct}%: {what}"),
    )
    .await
    .context("Tor bootstrap failed")?;
    Ok(Arc::new(t))
}

#[cfg(not(feature = "tor"))]
async fn tor_transport(_s: &Settings) -> anyhow::Result<Arc<dyn Transport>> {
    bail!("built without Tor support; use --transport tcp")
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with_ansi(std::io::stdout().is_terminal())
        .init();
    for step in sealtor_platform::harden_process() {
        tracing::warn!("hardening step failed: {step}");
    }

    let s = Settings::resolve(&args)?;
    if let Some(f) = &s.config_file {
        tracing::info!("config {}", f.display());
    }
    let limits = s.limits()?;
    tracing::info!(
        max_mailboxes = limits.max_mailboxes,
        floor_kib = s.mailbox_floor_kib,
        max_mailbox_mib = s.max_mailbox_mib,
        max_total_mib = s.max_total_mib,
        "relay limits"
    );
    if on_ram_fs(&s.state_dir) == Some(false) {
        tracing::warn!(
            "state dir {} is not on a RAM-backed filesystem (tmpfs): Tor state reaches the disk",
            s.state_dir.display()
        );
    }
    let store = new_store(limits);
    tokio::spawn(housekeeping(store.clone(), Duration::from_secs(60)));

    let (transport, key): (Arc<dyn Transport>, Zeroizing<ServiceKey>) = match s.transport {
        TransportKind::Tcp => (
            Arc::new(TcpTransport::new(s.listen.clone(), None)),
            Zeroizing::new([0; 32]),
        ),
        TransportKind::Tor => {
            let key = load_key(&s)?;
            (tor_transport(&s).await?, key)
        }
    };
    let listener = transport.listen(&key).await?;
    drop(key);
    let address = listener.public_address().to_string();
    tracing::info!("relay listening on {address}");
    std::fs::create_dir_all(&s.state_dir)?;
    tokio::spawn(status::writer(store.clone(), s.state_dir.clone(), address));
    serve(listener, store).await?;
    Ok(())
}

fn show_status(config: Option<PathBuf>, state_dir: Option<PathBuf>) -> anyhow::Result<()> {
    let s = Settings::resolve(&RunArgs {
        config,
        state_dir,
        ..Default::default()
    })?;
    let st = status::read(&s.state_dir)?;
    let (text, alive) = status::report(&st);
    print!("{text}");
    if !alive {
        std::process::exit(1);
    }
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if cli.keygen {
        return keygen();
    }
    match cli.cmd {
        None => run(cli.run).await,
        Some(Cmd::Run(a)) => run(a).await,
        Some(Cmd::Init(a)) => setup::init(a),
        Some(Cmd::Status { config, state_dir }) => show_status(config, state_dir),
        Some(Cmd::Keygen) => keygen(),
    }
}
