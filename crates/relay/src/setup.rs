//! `sealtor-relay init`: onion key, config file and (as root) a hardened
//! systemd service, asking a few questions.

use crate::config::{CONFIG_NAME, FileConfig, KEY_NAME, default_dir, is_root, on_ram_fs};
use anyhow::{Context, bail};
use clap::Args;
use std::io::Write;
use std::path::{Path, PathBuf};

const SERVICE_NAME: &str = "sealtor-relay.service";
const SYSTEMD_DIR: &str = "/etc/systemd/system";
const INSTALLED_BIN: &str = "/usr/local/bin/sealtor-relay";
/// systemd's RuntimeDirectory: a tmpfs, emptied when the service stops.
const SERVICE_STATE_DIR: &str = "/run/sealtor-relay";

#[derive(Args, Debug)]
pub struct InitArgs {
    /// Where to put the key and config file. Default: /etc/sealtor-relay as
    /// root, ~/.config/sealtor-relay otherwise.
    #[arg(long)]
    pub dir: Option<PathBuf>,
    /// Memory for stored messages, in MiB (asked if not given).
    #[arg(long)]
    pub max_total_mib: Option<usize>,
    /// Accept every default without asking (including, as root, installing
    /// and starting the systemd service).
    #[arg(long, short = 'y')]
    pub yes: bool,
    /// Replace an existing config file (the key is always kept).
    #[arg(long)]
    pub force: bool,
}

fn ask(question: &str, default: &str, yes: bool) -> anyhow::Result<String> {
    if yes {
        return Ok(default.into());
    }
    print!("{question} [{default}]: ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let line = line.trim();
    Ok(if line.is_empty() { default.into() } else { line.into() })
}

fn confirm(question: &str, yes: bool) -> anyhow::Result<bool> {
    let a = ask(&format!("{question} (Y/n)"), "Y", yes)?;
    Ok(!a.eq_ignore_ascii_case("n") && !a.eq_ignore_ascii_case("no"))
}

/// Creates `path` with `mode` (unix), failing if it exists.
fn create_new(path: &Path, text: &str, mode: u32) -> std::io::Result<()> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, mode);
    #[cfg(not(unix))]
    let _ = mode;
    o.open(path)?.write_all(text.as_bytes())
}

/// The key in `dir`, created if missing. Returns the onion address.
fn ensure_key(dir: &Path) -> anyhow::Result<String> {
    let path = dir.join(KEY_NAME);
    if path.exists() {
        let key = crate::read_key_file(&path)?;
        let address = crate::onion_address(&key)?;
        println!("✓ using the existing key {}", path.display());
        return Ok(address);
    }
    let key = crate::new_key()?;
    create_new(&path, &format!("{}\n", hex::encode(key.as_ref())), 0o600)
        .with_context(|| format!("cannot write {}", path.display()))?;
    println!(
        "✓ new onion key in {} (keep it secret; it is the relay's address)",
        path.display()
    );
    crate::onion_address(&key)
}

/// A systemd unit running `bin` with `config`, the key passed as a
/// credential, state in a tmpfs, as a throw-away user, without swap.
pub fn unit(bin: &Path, config: &Path, key: &Path) -> String {
    format!(
        "\
# Written by `sealtor-relay init`.
[Unit]
Description=SealTor relay (memory-only mailbox relay)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart={bin} run --config {config} --hs-key-file ${{CREDENTIALS_DIRECTORY}}/hs_key --state-dir ${{RUNTIME_DIRECTORY}}
LoadCredential=hs_key:{key}
DynamicUser=yes
RuntimeDirectory=sealtor-relay
RuntimeDirectoryMode=0700
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5
# Nothing may reach the disk: no core dumps, no swap.
LimitCORE=0
MemorySwapMax=0
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
CapabilityBoundingSet=

[Install]
WantedBy=multi-user.target
",
        bin = bin.display(),
        config = config.display(),
        key = key.display(),
    )
}

fn run(cmd: &str, args: &[&str]) -> anyhow::Result<()> {
    let ok = std::process::Command::new(cmd)
        .args(args)
        .status()
        .with_context(|| format!("cannot run {cmd}"))?
        .success();
    if !ok {
        bail!("`{cmd} {}` failed", args.join(" "));
    }
    Ok(())
}

pub fn init(a: InitArgs) -> anyhow::Result<()> {
    let root = is_root();
    let service = root && Path::new("/run/systemd/system").exists();
    let dir = match a.dir {
        Some(d) => d,
        None => PathBuf::from(ask(
            "Directory for the key and config",
            &default_dir().display().to_string(),
            a.yes,
        )?),
    };
    std::fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    #[cfg(unix)]
    {
        // Readable by the service's throw-away user; the key itself is 0600
        // and reaches the service as a systemd credential.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))?;
    }
    let dir = std::fs::canonicalize(&dir)?;
    let config = dir.join(CONFIG_NAME);
    if config.exists() && !a.force {
        bail!(
            "{} already exists: edit it, or run init again with --force to replace it",
            config.display()
        );
    }

    let address = ensure_key(&dir)?;
    let mib = match a.max_total_mib {
        Some(m) => m,
        None => ask("Memory for stored messages, in MiB", "256", a.yes)?
            .parse()
            .context("not a number")?,
    };
    let state_dir = if service {
        PathBuf::from(SERVICE_STATE_DIR)
    } else {
        let default = std::env::var_os("XDG_RUNTIME_DIR")
            .map(|d| PathBuf::from(d).join("sealtor-relay"))
            .unwrap_or_else(|| PathBuf::from("/dev/shm/sealtor-relay"));
        PathBuf::from(ask(
            "State directory (must be in RAM)",
            &default.display().to_string(),
            a.yes,
        )?)
    };
    if !service && on_ram_fs(&state_dir) == Some(false) {
        println!(
            "! {} is not on a RAM-backed filesystem: Tor state would reach the disk",
            state_dir.display()
        );
    }

    let file = FileConfig {
        hs_key_file: Some(KEY_NAME.into()),
        state_dir: Some(state_dir.clone()),
        max_total_mib: Some(mib),
        ..Default::default()
    };
    let text = format!(
        "# sealtor-relay configuration. Every key is optional; the command line wins.\n\
         # Other keys: transport, listen, arti_config, ttl_secs, max_mailbox_mib, mailbox_floor_kib.\n\
         # See `sealtor-relay run --help`.\n{}",
        toml::to_string(&file)?
    );
    if a.force {
        let _ = std::fs::remove_file(&config);
    }
    create_new(&config, &text, 0o644).with_context(|| format!("cannot write {}", config.display()))?;
    println!("✓ config in {}", config.display());
    let limits = crate::config::Settings::resolve(&crate::config::RunArgs {
        config: Some(config.clone()),
        ..Default::default()
    })?
    .limits()?;
    println!(
        "  {mib} MiB → up to {} mailboxes; plan about {} MiB of RAM in all, Tor included",
        limits.max_mailboxes,
        mib + 300
    );
    println!(
        "\nRelay address (give it to your users): {address}:{}\n",
        crate::ONION_PORT
    );

    if !service {
        if root {
            println!("systemd was not found: start the relay with");
        } else {
            println!("Start the relay with (or run `sudo sealtor-relay init` to install it as a service):");
        }
        println!("  sealtor-relay run");
        println!("and check it with\n  sealtor-relay status");
        return Ok(());
    }

    let mut bin = std::env::current_exe()?;
    if bin != Path::new(INSTALLED_BIN) && confirm(&format!("Copy this program to {INSTALLED_BIN}?"), a.yes)? {
        let tmp = PathBuf::from(format!("{INSTALLED_BIN}.new"));
        std::fs::copy(&bin, &tmp)?;
        std::fs::rename(&tmp, INSTALLED_BIN)?;
        bin = INSTALLED_BIN.into();
        println!("✓ installed {INSTALLED_BIN}");
    }
    let unit_text = unit(&bin, &config, &dir.join(KEY_NAME));
    let unit_path = Path::new(SYSTEMD_DIR).join(SERVICE_NAME);
    if !confirm(&format!("Install and start the systemd service {SERVICE_NAME}?"), a.yes)? {
        let local = dir.join(SERVICE_NAME);
        std::fs::write(&local, unit_text)?;
        println!("Service file left in {}; to use it:", local.display());
        println!("  sudo cp {} {SYSTEMD_DIR}/", local.display());
        println!("  sudo systemctl daemon-reload && sudo systemctl enable --now sealtor-relay");
        return Ok(());
    }
    std::fs::write(&unit_path, unit_text)?;
    run("systemctl", &["daemon-reload"])?;
    run("systemctl", &["enable", "--now", "sealtor-relay"])?;
    println!("✓ service started. Useful commands:");
    println!("  sudo sealtor-relay status            # state, use, refusals");
    println!("  sudo sealtor-relay monitor           # live dashboard");
    println!("  journalctl -u sealtor-relay -f       # logs");
    println!(
        "  sudo systemctl restart sealtor-relay # after editing {}",
        config.display()
    );
    println!("The first Tor start takes about a minute before the address is reachable.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_passes_the_key_as_a_credential_and_keeps_state_in_ram() {
        let u = unit(
            Path::new("/usr/local/bin/sealtor-relay"),
            Path::new("/etc/sealtor-relay/relay.toml"),
            Path::new("/etc/sealtor-relay/relay_hs_key"),
        );
        assert!(u.contains(
            "ExecStart=/usr/local/bin/sealtor-relay run --config /etc/sealtor-relay/relay.toml \
             --hs-key-file ${CREDENTIALS_DIRECTORY}/hs_key --state-dir ${RUNTIME_DIRECTORY}\n"
        ));
        assert!(u.contains("LoadCredential=hs_key:/etc/sealtor-relay/relay_hs_key\n"));
        assert!(u.contains("RuntimeDirectory=sealtor-relay\n"));
        assert!(u.contains("MemorySwapMax=0\n") && u.contains("LimitCORE=0\n"));
    }
}
