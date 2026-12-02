//! sealtor-relay: memory-only mailbox relay.
//!
//! Operational rules:
//! - never write user data to disk; Tor state goes to a tmpfs (`--state-dir`),
//! - the onion identity key is injected (file or env), never generated into storage,
//! - logs go to stdout only and never contain mailbox ids.
//!
//! Quick start: `sealtor-relay init` (key, config file, systemd service),
//! then `sealtor-relay status`.

mod admin;
mod config;
mod edit;
mod history;
mod logring;
mod monitor;
mod probe;
mod setup;
mod status;

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use config::{RunArgs, Settings, TransportKind, on_ram_fs};
use sealtor_relay::{housekeeping, new_store, serve};
use sealtor_transport::{Address, BoxStream, Listener, ServiceHealth, ServiceKey, TcpTransport, Transport};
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
    Status(Target),
    /// Live dashboard of the running relay.
    Monitor(Target),
    /// Make the running relay re-read its config file (limits only; other
    /// settings need a restart). Same as SIGHUP / `systemctl reload`.
    Reload(Target),
    /// Print a new onion identity key (hex) on stdout and its address on stderr.
    Keygen,
    /// Show the access code of a private relay (made on first use), or
    /// replace it with --rotate. Mailboxes already open keep working.
    Code(CodeArgs),
}

#[derive(Args, Debug)]
struct CodeArgs {
    /// Config file (to find the code file).
    #[arg(long, short = 'c', env = "SEALTOR_RELAY_CONFIG")]
    config: Option<PathBuf>,
    /// Make a new code; the old one stops opening mailboxes after `reload`.
    #[arg(long)]
    rotate: bool,
}

/// `sealtor-relay code`.
fn access_code(a: CodeArgs) -> anyhow::Result<()> {
    let s = Settings::resolve(&RunArgs {
        config: a.config,
        ..Default::default()
    })?;
    let (code, made) = edit::ensure_code(&s.access_code_file, a.rotate)?;
    if made {
        eprintln!("* wrote a new access code to {}", s.access_code_file.display());
    }
    println!("{}", sealtor_proto::access_code_text(&code));
    if s.access == config::AccessMode::Open {
        eprintln!("* the relay is open: set access = \"code\" in relay.toml, then `sealtor-relay reload`");
    } else if made {
        eprintln!("* run `sealtor-relay reload` to use it (mailboxes already open keep working)");
    }
    Ok(())
}

/// Writes a file only its owner can read.
pub(crate) fn write_private(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(text.as_bytes())?;
        f.write_all(b"\n")?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, format!("{text}\n"))?;
    Ok(())
}

/// Which running relay to talk to (through `<state dir>/admin.sock`).
#[derive(Args, Debug)]
struct Target {
    /// Config file (to find the state directory).
    #[arg(long, short = 'c', env = "SEALTOR_RELAY_CONFIG")]
    config: Option<PathBuf>,
    /// State directory of the relay (overrides the config file).
    #[arg(long, env = "SEALTOR_RELAY_STATE_DIR")]
    state_dir: Option<PathBuf>,
}

impl Target {
    fn state_dir(self) -> anyhow::Result<PathBuf> {
        Ok(Settings::resolve(&RunArgs {
            config: self.config,
            state_dir: self.state_dir,
            ..Default::default()
        })?
        .state_dir)
    }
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

/// The relay's listener, shared with the admin socket (for its health).
struct SharedListener(Arc<dyn Listener>);

#[async_trait::async_trait]
impl Listener for SharedListener {
    async fn accept(&self) -> std::io::Result<BoxStream> {
        self.0.accept().await
    }

    fn public_address(&self) -> Address {
        self.0.public_address()
    }

    fn health(&self) -> Option<ServiceHealth> {
        self.0.health()
    }
}

async fn run(args: RunArgs) -> anyhow::Result<()> {
    use tracing_subscriber::prelude::*;
    let logs = logring::LogRing::default();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(std::io::stdout().is_terminal())
                .with_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into())),
        )
        .with(logs.clone().with_filter(tracing_subscriber::filter::LevelFilter::INFO))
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
        private = limits.access.is_some(),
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

    let state_dir = s.state_dir.clone();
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
    let listener: Arc<dyn Listener> = Arc::from(transport.listen(&key).await?);
    drop(key);
    let transport_kind = match s.transport {
        TransportKind::Tcp => "tcp",
        TransportKind::Tor => "tor",
    };
    let config_file = s.config_file.as_ref().map(|p| p.display().to_string());
    let on_ram = on_ram_fs(&s.state_dir);
    let reload = reloader(args, s, store.clone());
    let address = listener.public_address().to_string();
    tracing::info!("relay listening on {address}");
    let health_of = listener.clone();
    let admin = admin::Admin {
        transport_kind,
        config_file,
        state_dir_on_ram: on_ram,
        health: Some(Arc::new(move || health_of.health())),
        transport: Some(transport.clone()),
        logs,
        ..admin::Admin::new(store.clone(), address, reload.clone())
    };
    // The traffic history: a reading every ten seconds.
    let sampler = admin.clone();
    tokio::spawn(async move {
        loop {
            sampler.sample().await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        }
    });
    #[cfg(unix)]
    {
        std::fs::create_dir_all(&state_dir)?;
        let socket = admin::bind(&state_dir)?;
        tokio::spawn(admin::serve(socket, admin));
        tokio::spawn(reload_on_sighup(reload));
    }
    #[cfg(not(unix))]
    let _ = (reload, admin, state_dir);
    serve(Box::new(SharedListener(listener)), store).await?;
    Ok(())
}

/// Re-reads the settings, applies the limits, and says what changed.
fn reloader(args: RunArgs, current: Settings, store: sealtor_relay::Shared) -> admin::Reload {
    let current = std::sync::Mutex::new(current);
    Arc::new(move || {
        let new = Settings::resolve(&args)?;
        let limits = new.limits()?;
        let mut old = current.lock().unwrap_or_else(|e| e.into_inner());
        let mut changes = Vec::new();
        for (name, a, b) in [
            ("max_total_mib", old.max_total_mib, new.max_total_mib),
            ("max_mailbox_mib", old.max_mailbox_mib, new.max_mailbox_mib),
            ("mailbox_floor_kib", old.mailbox_floor_kib, new.mailbox_floor_kib),
            ("ttl_secs", old.ttl_secs as usize, new.ttl_secs as usize),
        ] {
            if a != b {
                changes.push(format!("{name} {a} → {b}"));
            }
        }
        if old.access != new.access {
            changes.push(format!("access {:?} → {:?}", old.access, new.access));
        } else if old.access_code().ok().flatten() != limits.access {
            changes.push("new access code".into());
        }
        for (name, differs) in [
            ("transport", old.transport != new.transport),
            ("listen", old.listen != new.listen),
            ("hs_key_file", old.hs_key_file != new.hs_key_file),
            ("state_dir", old.state_dir != new.state_dir),
            ("arti_config", old.arti_config != new.arti_config),
        ] {
            if differs {
                changes.push(format!("{name} changed but needs a restart"));
            }
        }
        let max_mailboxes = limits.max_mailboxes;
        store.blocking_lock().set_limits(limits);
        *old = new;
        let summary = if changes.is_empty() {
            "no changes".to_string()
        } else {
            changes.join(", ")
        };
        tracing::info!(max_mailboxes, "config reloaded: {summary}");
        Ok(summary)
    })
}

#[cfg(unix)]
async fn reload_on_sighup(reload: admin::Reload) {
    let Ok(mut hup) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) else {
        return;
    };
    while hup.recv().await.is_some() {
        let r = reload.clone();
        if let Ok(Err(e)) = tokio::task::spawn_blocking(move || r()).await {
            tracing::warn!("reload failed: {e:#}");
        }
    }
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
        Some(Cmd::Status(t)) => {
            print!("{}", status::report(&admin::status(&t.state_dir()?).await?));
            Ok(())
        }
        Some(Cmd::Monitor(t)) => monitor::run(&t.state_dir()?).await,
        Some(Cmd::Reload(t)) => {
            println!("{}", admin::reload(&t.state_dir()?).await?);
            Ok(())
        }
        Some(Cmd::Keygen) => keygen(),
        Some(Cmd::Code(a)) => access_code(a),
    }
}
