//! `sealtor` — command-line client.
//!
//! `sealtor init --name <device>` once, then `sealtor run` for an interactive
//! session. Type `/help` inside the session.

use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use sealtor_core::{Core, CoreConfig, DbSecret, Event, FastState, FileStatus, Mode};
use sealtor_transport::{LazyTransport, TcpTransport, Transport};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::mpsc::UnboundedReceiver as Receiver;

#[derive(Parser, Debug)]
#[command(name = "sealtor", version, about = "SealTor command-line client")]
struct Cli {
    /// Data directory (defaults to the platform's per-user data dir).
    #[arg(long, global = true, env = "SEALTOR_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Database passphrase. Prompted for if not set. Prefer the env var over the flag.
    #[arg(long, global = true, env = "SEALTOR_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Create a new account with this device as its first device.
    Init {
        /// Human-readable device name, e.g. "laptop".
        #[arg(long)]
        name: String,
        /// Restore an account from its 24-word recovery phrase (prompted for)
        /// instead of creating a new one.
        #[arg(long)]
        recover: bool,
        /// Keep a random database key in the OS credential store (Keychain,
        /// Credential Manager, Secret Service) instead of using a passphrase.
        #[arg(long)]
        keystore: bool,
    },
    /// Start networking and open an interactive session.
    Run(NetArgs),
    /// Stay online in the background and serve the account to front ends
    /// (`sealtor-tui` attaches to it) through a local socket only this user
    /// can open.
    Daemon(NetArgs),
    /// Change the database passphrase (re-encrypts the database).
    Passwd {
        /// New passphrase. Prompted for if not set.
        #[arg(long, env = "SEALTOR_NEW_PASSPHRASE", hide_env_values = true)]
        new_passphrase: Option<String>,
    },
}

#[derive(Args, Debug)]
struct NetArgs {
    /// Network transport. `tcp` is plain TCP for local development only.
    #[arg(long, env = "SEALTOR_TRANSPORT", value_enum, default_value_t = TransportKind::Tor)]
    transport: TransportKind,
    /// Bind address for the inbound listener (TCP dev transport).
    #[arg(long, env = "SEALTOR_LISTEN", default_value = "127.0.0.1:0")]
    listen: String,
    /// Address advertised to peers in your invite (e.g. a docker service name).
    #[arg(long, env = "SEALTOR_ADVERTISE")]
    advertise: Option<String>,
    /// Mobile mode: no inbound listener (simulates iOS background constraints).
    #[arg(long)]
    mobile: bool,
    /// Relay to keep a mailbox on (added if missing). Same as `/relay add`.
    #[arg(long, env = "SEALTOR_RELAY")]
    relay: Option<String>,
    /// Extra Arti config (TOML), e.g. a private test network's `arti.toml`.
    #[arg(long, env = "SEALTOR_ARTI_CONFIG")]
    arti_config: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum TransportKind {
    /// Tor onion services (fixed .onion address per device).
    Tor,
    /// Plain TCP — NOT anonymous, development only.
    Tcp,
}

fn secret(cli: &Cli, data_dir: &std::path::Path, confirm: bool) -> Result<DbSecret> {
    sealtor_app::secret(data_dir, cli.passphrase.as_ref(), confirm)
}

async fn bootstrap_tor(data_dir: &std::path::Path, arti_config: &Option<PathBuf>) -> Result<Arc<dyn Transport>> {
    println!("* bootstrapping Tor (the first run can take a minute)...");
    let t = sealtor_app::bootstrap_tor(data_dir, arti_config.clone(), |pct, what| {
        println!("* tor {pct:>3}%: {what}")
    })
    .await?;
    println!("* Tor ready; publishing onion service (reachable after ~30-60 s)");
    Ok(t)
}

fn open(cli: &Cli, data_dir: PathBuf, transport: Arc<dyn Transport>, mode: Mode) -> Result<(Core, Receiver<Event>)> {
    let secret = secret(cli, &data_dir, false)?;
    Core::open(CoreConfig {
        data_dir,
        secret,
        transport,
        mode,
    })
    .context("cannot open database")
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                // Arti's own warnings (e.g. a single HSDir rejecting an upload) are routine
                // on the live network and would flood the REPL. RUST_LOG overrides this.
                sealtor_app::LOG_FILTER.into()
            }),
        )
        .with_writer(std::io::stderr)
        .init();
    sealtor_platform::harden_process();

    let cli = Cli::parse();
    let data_dir = match &cli.data_dir {
        Some(d) => d.clone(),
        None => sealtor_platform::default_data_dir()?,
    };

    match &cli.cmd {
        Cmd::Init {
            name,
            recover,
            keystore,
        } => {
            if Core::is_initialized(&data_dir) {
                bail!("already initialized at {}", data_dir.display());
            }
            let new_secret = || -> Result<DbSecret> {
                if *keystore {
                    sealtor_app::new_keystore_secret(&data_dir)
                } else {
                    secret(&cli, &data_dir, true)
                }
            };
            if *recover {
                let phrase = zeroize::Zeroizing::new(rpassword::prompt_password("Recovery phrase (24 words): ")?);
                let secret = new_secret()?;
                Core::init_recovered(&data_dir, &secret, name, &phrase, Default::default())
                    .context("recovery failed")?;
                println!("Restored your account on device \"{name}\" in {}", data_dir.display());
                println!("Your contacts must re-add you once: send them a new invite (/id).");
                return Ok(());
            }
            let secret = new_secret()?;
            Core::init(&data_dir, &secret, name).context("init failed")?;
            if *keystore {
                println!("Database key stored in the OS key store (no passphrase needed).");
            }
            println!("Initialized device \"{name}\" in {}", data_dir.display());
            println!("Next: write down your recovery phrase (/recovery inside `sealtor run`).");
            Ok(())
        }
        Cmd::Daemon(net) => daemon(&cli, data_dir, net).await,
        Cmd::Run(NetArgs {
            transport,
            listen,
            advertise,
            mobile,
            relay,
            arti_config,
        }) => {
            let mode = if *mobile { Mode::Mobile } else { Mode::Full };
            // Unlock first (fast, catches a wrong passphrase), then bring up the network.
            let lazy = Arc::new(LazyTransport::default());
            let (core, events) = open(&cli, data_dir.clone(), lazy.clone(), mode)?;
            match transport {
                TransportKind::Tcp => lazy.set(Arc::new(TcpTransport::new(listen.clone(), advertise.clone()))),
                TransportKind::Tor => lazy.set(bootstrap_tor(&data_dir, arti_config).await?),
            }
            if let Some(r) = relay
                && core.add_relay(r).await?
            {
                println!("* created mailbox on relay {r}");
            }
            repl(core, events).await
        }
        Cmd::Passwd { .. } if sealtor_app::uses_keystore(&data_dir) => {
            bail!("this database is unlocked by the OS key store, not a passphrase")
        }
        Cmd::Passwd { new_passphrase } => {
            // Networking stays off: open, re-key, exit.
            let offline = Arc::new(LazyTransport::default()); // never set: no network
            let (core, _events) = open(&cli, data_dir, offline, Mode::Mobile)?;
            let new = sealtor_app::prompt_passphrase(new_passphrase.as_ref(), "New passphrase", true)?;
            core.change_passphrase(&new, None).await?;
            println!("Passphrase changed.");
            Ok(())
        }
    }
}

/// `sealtor daemon`: unlock, serve the local endpoint, bring the network up,
/// run until Ctrl-C / SIGTERM.
async fn daemon(cli: &Cli, data_dir: PathBuf, net: &NetArgs) -> Result<()> {
    use sealtor_api::{AppEvent, Local, Profiles, Tagged, ipc};
    if !Core::is_initialized(&data_dir) {
        bail!("no account in {}; run `sealtor init` first", data_dir.display());
    }
    // Before asking for the passphrase: is one already running?
    if ipc::connect(&data_dir).await.is_ok() {
        bail!("a daemon is already running for {}", data_dir.display());
    }
    let mode = if net.mobile { Mode::Mobile } else { Mode::Full };
    let lazy = Arc::new(LazyTransport::default());
    let (core, events) = open(cli, data_dir.clone(), lazy.clone(), mode)?;
    let local = Local::new(Arc::new(core), events);
    let profiles = Profiles::open(local.clone(), lazy.clone())
        .await
        .context("cannot open the personas")?;
    let listener = ipc::Listener::bind(&data_dir).context("cannot open the local endpoint")?;
    eprintln!(
        "* daemon for device \"{}\" listening on {}",
        local.core().device_name(),
        ipc::endpoint(&data_dir)
    );
    if net.transport == TransportKind::Tcp {
        eprintln!("! TCP transport: NOT anonymous, development only");
    }

    // A short log of the network state; never names or message contents.
    let mut log = profiles.subscribe();
    tokio::spawn(async move {
        let mut last_pct = None;
        while let Ok(Tagged { persona, event: ev }) = log.recv().await {
            if let Some(p) = persona {
                // Personas: only whether they are up, by a short id.
                let p = &p[..p.len().min(8)];
                match ev {
                    AppEvent::Started => eprintln!("* persona {p}: network started"),
                    AppEvent::NetFailed(e) => eprintln!("! persona {p}: {e}"),
                    _ => {}
                }
                continue;
            }
            match ev {
                AppEvent::TorProgress { pct, what } if last_pct != Some(pct) => {
                    last_pct = Some(pct);
                    eprintln!("* tor {pct:>3}%: {what}");
                }
                AppEvent::TorReady => eprintln!("* Tor ready; publishing onion service (reachable after ~30-60 s)"),
                AppEvent::MailboxCreated { relay } => eprintln!("* created mailbox on relay {relay}"),
                AppEvent::Started => eprintln!("* network started ({mode:?} mode)"),
                AppEvent::NetFailed(e) => eprintln!("! network failed to start: {e}"),
                AppEvent::Core(Event::Listening { address }) => eprintln!("* listening on {address}"),
                AppEvent::Core(Event::RelayStatus { relay, reachable }) => eprintln!(
                    "* relay {relay} {}",
                    if reachable { "reachable" } else { "UNREACHABLE" }
                ),
                AppEvent::Core(Event::Warning(w)) => eprintln!("! {w}"),
                _ => {}
            }
        }
    });
    {
        let (profiles, lazy) = (profiles.clone(), lazy.clone());
        let cfg = sealtor_app::NetConfig {
            data_dir,
            tor: net.transport == TransportKind::Tor,
            listen: net.listen.clone(),
            advertise: net.advertise.clone(),
            relay: net.relay.clone(),
            arti_config: net.arti_config.clone(),
        };
        // A failure is reported as an event; the daemon keeps serving.
        tokio::spawn(async move { sealtor_app::start_network(&profiles, &lazy, cfg).await });
    }

    tokio::select! {
        r = sealtor_api::serve(listener, profiles.clone()) => r.context("local endpoint failed")?,
        _ = shutdown_signal() => eprintln!("* shutting down"),
    }
    profiles.pause_all().await?;
    Ok(())
}

/// Ctrl-C, or SIGTERM (systemd, docker stop).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("cannot watch SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

const HELP: &str = "\
commands:
  /id                       show your ids and a NEW one-time invite (valid 7 days)
  /add <invite> <name>      add a contact from their invite (sends an encrypted request)
  /contacts                 list contacts and their devices
  /verify <name> [ok|reset] show the safety number; `ok` once it matches theirs
  /remove <name>            delete a contact and its history (rotates your address/mailboxes)
  /msg <name> <text...>     send an end-to-end encrypted message
  /history <name> [n]       show last n messages (default 20)
  /file <name> <path>       send a file (up to 16 MiB), end-to-end encrypted
  /files <name>             list the files of a conversation, numbered
  /save <name> <n> [dest]   save file n of /files (default ~/Downloads; never overwrites)
  /relay add|rm <addr>      manage your relay mailboxes
  /relay                    list your relays
  /rotate                   new onion address + relay mailboxes (contacts are told, encrypted)
  /devices                  list the devices of your account
  /link                     (new device) show a code to join an existing account
  /link <code>              (primary device) add the device that shows <code>
  /revoke <name|id>         (primary device) remove a device from your account
  /recovery                 (primary device) show the 24-word recovery phrase
  /recover <24 words>       (linked device) become the primary, if the primary is lost
  /fetch                    check relay mailboxes now
  /fast [on|off]            fast path (direct QUIC, your IP visible to the contact): settings / master switch
  /fast <option> on|off     options: lan (more planned: upnp direct relayed public_stun)
  /fast connect <name>      offer a fast path to a contact (both must allow it)
  /fast <name> [<opt> on|off|inherit]  per-contact setting, within the global ones
  /pause  /resume           stop / restart networking (lifecycle test)
  /help                     this text
  /quit                     exit";

use sealtor_app::{clean, fmt_time, human_size};

async fn repl(core: Core, mut events: Receiver<Event>) -> Result<()> {
    core.start().await?;
    println!(
        "SealTor — device \"{}\" ({:?} mode). Type /help.",
        core.device_name(),
        core.mode()
    );

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    loop {
        tokio::select! {
            ev = events.recv() => match ev {
                Some(ev) => print_event(ev),
                None => break,
            },
            line = lines.next_line() => {
                let Some(line) = line? else { break };
                match handle(&core, line.trim()).await {
                    Ok(true) => break,
                    Ok(false) => {}
                    Err(e) => println!("error: {e}"),
                }
            }
        }
    }
    core.pause().await?;
    Ok(())
}

fn print_event(ev: Event) {
    match ev {
        Event::Listening { address } => println!("* listening on {address}"),
        Event::MessageReceived {
            from, body, sent_at_ms, ..
        } => {
            println!("[{} UTC] <{}> {}", fmt_time(sent_at_ms), clean(&from), clean(&body))
        }
        Event::MessageDelivered { message_id, device } => {
            println!("* delivered {} to device {device}", &message_id.to_string()[..8])
        }
        Event::MessageRelayed { message_id, device } => {
            println!(
                "* {} left in relay mailbox of device {device} (recipient offline)",
                &message_id.to_string()[..8]
            )
        }
        Event::RelayStatus { relay, reachable } => {
            println!(
                "* relay {relay} {}",
                if reachable { "reachable" } else { "UNREACHABLE" }
            )
        }
        Event::ContactAutoAdded { name } => {
            println!(
                "* {} accepted your invite and is now a contact (unverified: /verify {0})",
                clean(&name)
            )
        }
        Event::SentFromOtherDevice {
            to, body, sent_at_ms, ..
        } => {
            println!(
                "[{} UTC] <me → {}> {}  (from your other device)",
                fmt_time(sent_at_ms),
                clean(&to),
                clean(&body)
            )
        }
        Event::ContactSynced { name } => println!("* contact {} synced from your other device", clean(&name)),
        Event::ContactRemoved { name } => println!("* contact {} removed on your other device", clean(&name)),
        Event::Linked { account } => {
            println!("* this device joined account {account}; contacts and devices are syncing")
        }
        Event::FileReceived {
            from,
            name,
            size,
            sent_at_ms,
            ..
        } => {
            let from = clean(&from);
            println!(
                "[{} UTC] <{from}> [file] {} ({})  (receiving; /files {from})",
                fmt_time(sent_at_ms),
                clean(&name),
                human_size(size)
            )
        }
        Event::FileSentFromOtherDevice {
            to,
            name,
            size,
            sent_at_ms,
            ..
        } => println!(
            "[{} UTC] <me → {}> [file] {} ({})  (from your other device)",
            fmt_time(sent_at_ms),
            clean(&to),
            clean(&name),
            human_size(size)
        ),
        Event::FileComplete { message_id, ok } => {
            let id = &message_id.to_string()[..8];
            if ok {
                println!("* file {id} fully received: /files <name>, then /save <name> <n>")
            } else {
                println!("! file {id} arrived damaged (does not match its hash); it cannot be saved")
            }
        }
        Event::Warning(w) => println!("! {w}"),
        // Personas are opened by the daemon and the TUI, not by this REPL.
        Event::PersonaAdded { label, .. } => println!(
            "* persona \"{}\" was added on another device (open it in the TUI or the daemon)",
            clean(&label)
        ),
        Event::PersonaRemoved { label, .. } => {
            println!("* persona \"{}\" was deleted on another device", clean(&label))
        }
        Event::PersonaLinkRequested { .. } => {}
        // Groups are used from the TUI; the REPL only shows that they happen.
        Event::GroupMessage { from, body, .. } => println!("[group] {}: {}", clean(&from), clean(&body)),
        Event::GroupUpdated { changes } => println!("* group roster changed ({} changes)", changes.len()),
        Event::GroupJoinRequest { name } => println!("* {} asks to join the group", clean(&name)),
        Event::GroupJoined { group } => println!("* joined the group {}", clean(&group)),
        Event::GroupFileReceived { from, name, .. } => {
            println!("[group] {} sent a file: {}", clean(&from), clean(&name))
        }
        Event::GroupProposed { proposal } => println!("* {} made a group proposal", clean(&proposal.proposer)),
        Event::GroupBallot { voter, veto, .. } => {
            println!(
                "* {} {} a group proposal",
                clean(&voter),
                if veto { "vetoed" } else { "voted for" }
            )
        }
        Event::GroupProposalClosed { .. } => println!("* a group proposal did not pass"),
        Event::GroupOffer { from, group, .. } => {
            println!("* {} invites you to a new group: {}", clean(&from), clean(&group))
        }
        Event::RelayAccessRefused { relay, .. } => {
            println!("! relay {} refused the access code (or needs one)", clean(&relay))
        }
        Event::GroupGap { from, missing } => println!("! {missing} group message(s) from {} are missing", clean(&from)),
        Event::FastPath { contact, state } => {
            let c = clean(&contact);
            match state {
                FastState::Open { path, remote } => println!(
                    "* fast path to {c} open: {} to {remote} ({c} sees your address too)",
                    path.name()
                ),
                FastState::Closed => println!("* fast path to {c} closed; messages go over Tor again"),
                FastState::Declined => println!("* {c} does not allow a fast path with you"),
                FastState::Failed(e) => println!("! fast path to {c} failed: {e}"),
            }
        }
    }
}

/// Returns `Ok(true)` when the session should end.
async fn handle(core: &Core, line: &str) -> Result<bool> {
    if line.is_empty() {
        return Ok(false);
    }
    let (cmd, rest) = line.split_once(' ').map(|(c, r)| (c, r.trim())).unwrap_or((line, ""));
    match cmd {
        "/help" => println!("{HELP}"),
        "/quit" | "/exit" => return Ok(true),
        "/id" => {
            println!("account: {}", core.account_id_hex());
            if !core.is_primary() {
                println!("(linked device: invites made here work for your whole account)");
            }
            println!("device:  {} ({})", core.device_id_hex(), core.device_name());
            println!("invite (one-time, valid 7 days — give it to ONE person):");
            println!("{}", core.invite().await?);
        }
        "/add" => {
            let (invite, name) = rest.split_once(' ').context("usage: /add <invite> <name>")?;
            let stored = core.add_contact(invite, name.trim()).await?;
            println!("* contact saved as {stored}");
        }
        "/contacts" => {
            let cs = core.contacts().await?;
            if cs.is_empty() {
                println!("(no contacts)");
            }
            for c in cs {
                println!(
                    "{}  [{}]  devices: {}",
                    clean(&c.name),
                    if c.verified { "verified" } else { "unverified" },
                    c.devices.len()
                );
            }
        }
        "/verify" => {
            let mut parts = rest.split_whitespace();
            let name = parts.next().context("usage: /verify <name> [ok|reset]")?;
            match parts.next() {
                None => {
                    println!("safety number with {name}:");
                    println!("  {}", core.safety_number(name).await?);
                    println!("compare it with theirs (in person or by call); if equal: /verify {name} ok");
                }
                Some("ok") => {
                    core.set_verified(name, true).await?;
                    println!("* {name} marked as verified");
                }
                Some("reset") => {
                    core.set_verified(name, false).await?;
                    println!("* {name} marked as unverified");
                }
                Some(_) => println!("usage: /verify <name> [ok|reset]"),
            }
        }
        "/remove" => {
            let name = rest.split_whitespace().next().context("usage: /remove <name>")?;
            core.remove_contact(name).await?;
            println!("* removed {name}");
            println!("* your address/mailboxes were rotated; other contacts get the new ones encrypted");
        }
        "/devices" => {
            for d in core.devices().await? {
                println!(
                    "{}  {}{}{}",
                    &d.device_id[..8],
                    clean(&d.name),
                    if d.this_device { "  (this device)" } else { "" },
                    if d.reachable { "" } else { "  (no route yet)" }
                );
            }
            println!(
                "{}",
                if core.is_primary() {
                    "this is the primary device (holds the account key)"
                } else {
                    "linked device (the primary device links and revokes devices)"
                }
            );
        }
        "/link" if rest.is_empty() => {
            let code = core.link_code().await?;
            println!("enter this on your primary device within 10 minutes:  /link <code>");
            println!("{code}");
            println!("(keep this session running; you'll see \"joined account\" when done)");
        }
        "/link" => {
            let name = core.link_device(rest).await?;
            println!(
                "* linking \"{}\"; it receives your contacts once it is reachable",
                clean(&name)
            );
        }
        "/recovery" => {
            let phrase = core.recovery_phrase().await?;
            println!("recovery phrase — write it on paper, keep it offline, never type it into anything else:");
            for (i, w) in phrase.split(' ').enumerate() {
                print!("{:>2}. {w:<10}{}", i + 1, if i % 6 == 5 { "\n" } else { " " });
            }
            println!("anyone with these words controls your account.");
        }
        "/recover" => {
            core.promote_to_primary(rest).await?;
            println!("* this device is now the primary; revoke the lost one with /revoke <name>");
        }
        "/revoke" => {
            let which = rest.split_whitespace().next().context("usage: /revoke <name|id>")?;
            let name = core.revoke_device(which).await?;
            println!(
                "* removed device {}; contacts are told (signed device list)",
                clean(&name)
            );
        }
        "/rotate" => {
            core.rotate_routes().await?;
            println!("* new address and mailboxes in use; contacts are being told (encrypted)");
        }
        "/file" => {
            let (name, path) = rest.split_once(' ').context("usage: /file <name> <path>")?;
            let path = sealtor_app::user_path(path);
            let size = std::fs::metadata(&path)
                .with_context(|| format!("cannot read {}", path.display()))?
                .len();
            if size > sealtor_core::MAX_FILE_BYTES as u64 {
                bail!(
                    "file too large: {} (max {})",
                    human_size(size),
                    human_size(sealtor_core::MAX_FILE_BYTES as u64)
                );
            }
            let data = std::fs::read(&path).with_context(|| format!("cannot read {}", path.display()))?;
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let f = core.send_file(name, &file_name, data).await?;
            println!(
                "* queued {} ({}, {} chunks) as {}",
                clean(&f.name),
                human_size(f.size),
                f.chunks,
                &f.message_id.to_string()[..8]
            );
        }
        "/files" => {
            let name = rest.split_whitespace().next().context("usage: /files <name>")?;
            let files = core.files(name).await?;
            if files.is_empty() {
                println!("(no files with {name})");
            }
            for (i, f) in files.iter().enumerate() {
                let state = match f.status {
                    FileStatus::Complete if f.outgoing => "sent".to_owned(),
                    FileStatus::Complete => "received".to_owned(),
                    FileStatus::Corrupt => "DAMAGED".to_owned(),
                    FileStatus::Incomplete => format!("receiving {}/{}", f.received, f.chunks),
                };
                println!(
                    "{:>3}  {} {} ({})  {state}",
                    i + 1,
                    if f.outgoing { "→" } else { "←" },
                    clean(&f.name),
                    human_size(f.size)
                );
            }
        }
        "/save" => {
            let mut parts = rest.splitn(3, ' ');
            let (Some(name), Some(n)) = (parts.next(), parts.next()) else {
                bail!("usage: /save <name> <n> [dest]");
            };
            let n: usize = n
                .parse()
                .ok()
                .filter(|n| *n > 0)
                .context("usage: /save <name> <n> [dest]")?;
            let files = core.files(name).await?;
            let f = files
                .get(n - 1)
                .with_context(|| format!("no file {n} (see /files {name})"))?;
            let (file_name, data) = core.file_data(f.message_id).await?;
            let dest = parts
                .next()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(sealtor_app::user_path);
            let path = sealtor_app::save_file(dest.as_deref(), &file_name, &data).context("cannot write the file")?;
            println!("* saved to {}", path.display());
        }
        "/msg" => {
            let (name, text) = rest.split_once(' ').context("usage: /msg <name> <text>")?;
            let id = core.send(name, text.trim()).await?;
            println!("* queued {}", &id.to_string()[..8]);
        }
        "/history" => {
            let mut parts = rest.split_whitespace();
            let name = parts.next().context("usage: /history <name> [n]")?;
            let n = parts.next().map(str::parse).transpose()?.unwrap_or(20);
            let files = core.files(name).await?;
            for m in core.history(name, n).await? {
                let who = if m.outgoing { "me" } else { name };
                let body = match files.iter().find(|f| f.message_id == m.message_id) {
                    Some(f) => format!("[file] {} ({})", clean(&f.name), human_size(f.size)),
                    None => clean(&String::from_utf8_lossy(&m.body)),
                };
                let mark = match (m.outgoing, m.state) {
                    (true, sealtor_core::MessageState::Pending) => " (pending)",
                    (true, sealtor_core::MessageState::Relayed) => " (in relay)",
                    (true, sealtor_core::MessageState::Failed) => " (REFUSED by recipient)",
                    _ => "",
                };
                println!("[{} UTC] <{who}> {body}{mark}", fmt_time(m.sent_at_ms));
            }
        }
        "/relay" => {
            let mut parts = rest.split_whitespace();
            match (parts.next(), parts.next()) {
                (None, _) => {
                    let relays = core.relays();
                    if relays.is_empty() {
                        println!("(no relays — others can only reach you directly)");
                    }
                    for r in relays {
                        println!("{r}");
                    }
                }
                (Some("add"), Some(addr)) => {
                    if core.add_relay(addr).await? {
                        println!("* mailbox created on {addr}; contacts are told (encrypted)");
                    } else {
                        println!("* already using {addr}");
                    }
                }
                (Some("rm"), Some(addr)) => {
                    if core.remove_relay(addr).await? {
                        println!("* removed {addr}");
                    } else {
                        println!("* not using {addr}");
                    }
                }
                _ => println!("usage: /relay [add|rm <addr>]"),
            }
        }
        "/fast" => {
            use sealtor_app::FastCmd;
            let usage = "usage: /fast [on|off] | /fast <option> on|off | /fast connect <name> | /fast <name> [<option> on|off|inherit]";
            match sealtor_app::parse_fast(rest).context(usage)? {
                FastCmd::Show => {
                    let g = core.fast_settings().await?;
                    println!("fast path: {}", if g.enabled { "on" } else { "off" });
                    for (o, on) in &g.options {
                        let planned = if o.implemented() { "" } else { "  (planned)" };
                        println!("  {:<12} {}{planned}", o.name(), if *on { "on" } else { "off" });
                    }
                    for s in core.fast_sessions().await? {
                        println!(
                            "* open: {} ({}) {} {}",
                            clean(&s.contact),
                            s.device,
                            s.path.name(),
                            s.remote
                        );
                    }
                }
                FastCmd::Master(on) => core.set_fast(None, on).await?,
                FastCmd::Option(o, on) => core.set_fast(Some(o), on).await?,
                FastCmd::Connect(name) => {
                    core.fast_connect(&name).await?;
                    println!("* fast path offered to {name}; waiting for the answer (over Tor)");
                }
                FastCmd::Contact(name) => {
                    for (o, v) in core.contact_fast(&name).await? {
                        println!("  {:<12} {v:?}", o.name());
                    }
                }
                FastCmd::ContactSet(name, o, v) => core.set_contact_fast(&name, o, v).await?,
            }
        }
        "/fetch" => {
            let n = core.fetch_once(std::time::Duration::from_secs(60)).await?;
            println!("* {n} new message(s) from relays");
        }
        "/pause" => {
            core.pause().await?;
            println!("* paused");
        }
        "/resume" => {
            core.resume().await?;
            println!("* resumed");
        }
        _ => println!("unknown command; /help"),
    }
    Ok(false)
}
