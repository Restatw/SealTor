//! `sealtor-tui` — terminal UI for SealTor.
//!
//! A single scrolling transcript with an input box at the bottom: `/chat bob`
//! picks a conversation, then plain text is sent to it. `/` opens a command
//! menu; commands print details into the transcript. Same data directory and
//! database as the `sealtor` CLI.

mod app;
mod commands;
mod ui;

use anyhow::{Context, Result, bail};
use app::{Action, App, Tor};
use clap::{Parser, ValueEnum};
use commands::Out;
use ratatui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event as TermEvent, KeyEventKind};
use ratatui::crossterm::execute;
use sealtor_core::{Core, CoreConfig, Event, Mode};
use sealtor_transport::{LazyTransport, TcpTransport};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Parser, Debug)]
#[command(name = "sealtor-tui", version, about = "SealTor terminal UI")]
struct Args {
    /// Data directory (defaults to the platform's per-user data dir; same as `sealtor`).
    #[arg(long, env = "SEALTOR_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Database passphrase. Prompted for if not set. Prefer the env var over the flag.
    #[arg(long, env = "SEALTOR_PASSPHRASE", hide_env_values = true)]
    passphrase: Option<String>,
    /// Device name when creating a new account (asked for if missing).
    #[arg(long)]
    name: Option<String>,
    /// New account: keep the database key in the OS credential store.
    #[arg(long)]
    keystore: bool,
    /// Network transport. `tcp` is plain TCP for local development only.
    #[arg(long, env = "SEALTOR_TRANSPORT", value_enum, default_value_t = TransportKind::Tor)]
    transport: TransportKind,
    /// Bind address for the inbound listener (TCP dev transport).
    #[arg(long, env = "SEALTOR_LISTEN", default_value = "127.0.0.1:0")]
    listen: String,
    /// Address advertised to peers in your invite (TCP dev transport).
    #[arg(long, env = "SEALTOR_ADVERTISE")]
    advertise: Option<String>,
    /// Mobile mode: no inbound listener, relay mailboxes only.
    #[arg(long)]
    mobile: bool,
    /// Relay to keep a mailbox on (added if missing).
    #[arg(long, env = "SEALTOR_RELAY")]
    relay: Option<String>,
    /// Extra Arti config (TOML), e.g. a private test network's `arti.toml`.
    #[arg(long, env = "SEALTOR_ARTI_CONFIG")]
    arti_config: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum TransportKind {
    Tor,
    Tcp,
}

/// Everything the UI task reacts to.
enum Msg {
    Term(TermEvent),
    Core(Event),
    /// A background command finished.
    Done(Result<Vec<Out>>),
    TorProgress(u8, String),
    TorReady,
    Started,
    NetFailed(String),
    Info(String),
    Contacts(Vec<String>),
}

fn main() -> Result<()> {
    sealtor_platform::harden_process();
    let args = Args::parse();
    let data_dir = match &args.data_dir {
        Some(d) => d.clone(),
        None => sealtor_platform::default_data_dir()?,
    };
    // Everything that may prompt happens before the screen switches to the UI.
    if !Core::is_initialized(&data_dir) {
        create(&args, &data_dir)?;
    }
    let secret = sealtor_app::secret(&data_dir, args.passphrase.as_ref(), false)?;

    // Logs would corrupt the screen; they go to a file in the data dir.
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(data_dir.join("sealtor-tui.log"))
        .context("cannot open the log file")?;
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| sealtor_app::LOG_FILTER.into()),
        )
        .with_ansi(false)
        .with_writer(std::sync::Mutex::new(log))
        .init();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(run(args, data_dir, secret))
}

/// First start in this data dir: create the account (asks for a name and
/// passphrase on the plain terminal).
fn create(args: &Args, data_dir: &std::path::Path) -> Result<()> {
    println!("SealTor：{} 還沒有帳號，現在建立一個。", data_dir.display());
    let name = match &args.name {
        Some(n) => n.clone(),
        None => {
            print!("裝置名稱（例如 laptop）：");
            std::io::stdout().flush()?;
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            s.trim().to_owned()
        }
    };
    if name.is_empty() {
        bail!("需要裝置名稱");
    }
    let secret = if args.keystore {
        sealtor_app::new_keystore_secret(data_dir)?
    } else {
        sealtor_core::DbSecret::passphrase(sealtor_app::prompt_passphrase(
            args.passphrase.as_ref(),
            "設定資料庫密碼",
            true,
        )?)
    };
    Core::init(data_dir, &secret, &name).context("建立帳號失敗")?;
    println!("已建立裝置「{name}」。進入介面後請先用 /recovery 抄下救援詞。");
    Ok(())
}

async fn run(args: Args, data_dir: PathBuf, secret: sealtor_core::DbSecret) -> Result<()> {
    let mode = if args.mobile { Mode::Mobile } else { Mode::Full };
    let lazy = Arc::new(LazyTransport::default());
    let (core, mut events) = Core::open(CoreConfig {
        data_dir: data_dir.clone(),
        secret,
        transport: lazy.clone(),
        mode,
    })
    .context("cannot open database (wrong passphrase?)")?;
    let core = Arc::new(core);
    let (tx, mut rx) = mpsc::unbounded_channel::<Msg>();

    // Terminal input on its own thread (crossterm's reader blocks).
    {
        let tx = tx.clone();
        std::thread::spawn(move || {
            while let Ok(ev) = event::read() {
                if tx.send(Msg::Term(ev)).is_err() {
                    break;
                }
            }
        });
    }
    // Core events.
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                if tx.send(Msg::Core(ev)).is_err() {
                    break;
                }
            }
        });
    }
    // Network: Tor (or TCP), then the relay, then start.
    let mut app = App::new(core.device_name(), core.is_primary(), args.mobile);
    app.lines(ui::welcome(&app.device));
    match args.transport {
        TransportKind::Tcp => {
            lazy.set(Arc::new(TcpTransport::new(args.listen.clone(), args.advertise.clone())));
            app.warn("TCP 開發模式：不匿名，只能用在本機測試");
        }
        TransportKind::Tor => app.net.tor = Tor::Starting(0, "啟動中".into()),
    }
    {
        let (tx, core, lazy) = (tx.clone(), core.clone(), lazy.clone());
        let (tor, relay, arti_config) = (
            args.transport == TransportKind::Tor,
            args.relay.clone(),
            args.arti_config,
        );
        tokio::spawn(async move {
            let res: Result<()> = async {
                if tor {
                    let p = tx.clone();
                    let t = sealtor_app::bootstrap_tor(&data_dir, arti_config, move |pct, what| {
                        let _ = p.send(Msg::TorProgress(pct, what));
                    })
                    .await?;
                    lazy.set(t);
                    let _ = tx.send(Msg::TorReady);
                }
                if let Some(r) = relay
                    && core.add_relay(&r).await?
                {
                    let _ = tx.send(Msg::Info(format!("已在 relay {r} 建立信箱")));
                }
                core.start().await?;
                let _ = tx.send(Msg::Started);
                Ok(())
            }
            .await;
            if let Err(e) = res {
                let _ = tx.send(Msg::NetFailed(format!("{e:#}")));
            }
        });
    }
    match commands::contact_names(&core).await {
        Ok(c) => app.contacts = c,
        Err(e) => app.error(format!("{e:#}")),
    }

    let mut term = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let result = ui_loop(&mut term, &mut app, &core, &tx, &mut rx).await;
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    core.pause().await?;
    result
}

async fn ui_loop(
    term: &mut ratatui::DefaultTerminal,
    app: &mut App,
    core: &Arc<Core>,
    tx: &mpsc::UnboundedSender<Msg>,
    rx: &mut mpsc::UnboundedReceiver<Msg>,
) -> Result<()> {
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    loop {
        term.draw(|f| ui::draw(f, app))?;
        if let Some(text) = app.clipboard.take() {
            copy_to_clipboard(&text);
        }
        let page = term.size().map(|s| s.height.saturating_sub(6) as usize).unwrap_or(10);
        let msg = tokio::select! {
            m = rx.recv() => match m { Some(m) => m, None => return Ok(()) },
            _ = tick.tick() => {
                // Only animate while something is in progress.
                if app.busy > 0 || matches!(app.net.tor, Tor::Starting(..)) {
                    app.tick += 1;
                }
                continue;
            }
        };
        match msg {
            Msg::Term(TermEvent::Key(k)) if k.kind != KeyEventKind::Release => match app.key(k, page) {
                Action::None => {}
                Action::Quit => return Ok(()),
                Action::Run(line) => spawn(app, core, tx, line, None),
                Action::Send { to, text } => spawn(app, core, tx, text, Some(to)),
            },
            Msg::Term(TermEvent::Paste(s)) => app.paste(&s),
            Msg::Term(_) => {}
            Msg::Core(ev) => {
                if app.event(ev) {
                    refresh_contacts(core, tx);
                }
            }
            Msg::Done(res) => {
                app.busy = app.busy.saturating_sub(1);
                match res {
                    Ok(outs) => outs.into_iter().for_each(|o| app.apply(o)),
                    Err(e) => app.error(format!("{e:#}")),
                }
            }
            Msg::TorProgress(p, what) => app.net.tor = Tor::Starting(p, what),
            Msg::TorReady => {
                app.net.tor = Tor::Ready;
                app.note("Tor 已就緒，正在發布 onion 服務（約 30–60 秒後別人才連得到）");
            }
            Msg::Started => {
                app.net.started = true;
                app.note(format!(
                    "網路已啟動（{}模式）",
                    if app.mobile { "行動" } else { "完整" }
                ));
            }
            Msg::NetFailed(e) => {
                if matches!(app.net.tor, Tor::Starting(..)) {
                    app.net.tor = Tor::Failed(e.clone());
                }
                app.error(format!("網路啟動失敗：{e}"));
            }
            Msg::Info(s) => app.note(s),
            Msg::Contacts(c) => app.apply(Out::Contacts(c)),
        }
    }
}

/// Runs a command (or, with `to`, sends a message) in the background.
fn spawn(app: &mut App, core: &Arc<Core>, tx: &mpsc::UnboundedSender<Msg>, line: String, to: Option<String>) {
    app.busy += 1;
    let (core, tx, chat) = (core.clone(), tx.clone(), app.chat.clone());
    tokio::spawn(async move {
        let res = match to {
            Some(to) => commands::send(&core, &to, &line).await.map(|o| vec![o]),
            None => commands::run(core, chat, line).await,
        };
        let _ = tx.send(Msg::Done(res));
    });
}

/// OSC 52: asks the terminal to put `text` on the system clipboard. Terminals
/// without support ignore it.
fn copy_to_clipboard(text: &str) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(text);
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{b64}\x07");
    let _ = out.flush();
}

fn refresh_contacts(core: &Arc<Core>, tx: &mpsc::UnboundedSender<Msg>) {
    let (core, tx) = (core.clone(), tx.clone());
    tokio::spawn(async move {
        if let Ok(c) = commands::contact_names(&core).await {
            let _ = tx.send(Msg::Contacts(c));
        }
    });
}
