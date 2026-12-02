//! `sealtor-tui` — terminal UI for SealTor.
//!
//! A single scrolling transcript with an input box at the bottom: `/chat bob`
//! picks a conversation, then plain text is sent to it. `/` opens a command
//! menu; commands print details into the transcript. Same data directory and
//! database as the `sealtor` CLI.
//!
//! If `sealtor daemon` is running for the data directory, the UI attaches to
//! it (no passphrase, no Tor start-up, and the device stays online after the
//! UI closes); otherwise it runs the account in this process.

#[macro_use]
mod i18n;
mod app;
mod commands;
mod ui;

use anyhow::{Context, Result, bail};
use app::{Action, App, Tor};
use clap::{Parser, ValueEnum};
use commands::Out;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture, Event as TermEvent,
    KeyEventKind, MouseButton, MouseEventKind,
};
use ratatui::crossterm::execute;
use sealtor_api::{Accounts, Api, AppEvent, Local, Profiles, RemoteClient, Tagged, ipc};
use sealtor_core::{Core, CoreConfig, Event, Mode};
use sealtor_transport::LazyTransport;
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
    /// Require a running `sealtor daemon` (fail if there is none). By default
    /// the UI attaches to one if it is running.
    #[arg(long, conflicts_with = "no_attach")]
    attach: bool,
    /// Run the account in this process even if a daemon is running (which
    /// then fails: one data directory, one process).
    #[arg(long)]
    no_attach: bool,
    /// Interface language: `en` or `zh-TW` (default: from the locale; English
    /// unless it is Chinese). `/lang` switches while running.
    #[arg(long, env = "SEALTOR_LANG")]
    lang: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum TransportKind {
    Tor,
    Tcp,
}

/// Everything the UI task reacts to.
enum Msg {
    Term(TermEvent),
    App(Tagged),
    /// A background command finished.
    Done(Result<Vec<Out>>),
    Contacts(Vec<String>),
    Personas(Vec<sealtor_api::PersonaInfo>),
    /// The shown persona's group, as just loaded.
    /// A persona's group, as just loaded.
    Group(String, Option<sealtor_api::GroupInfo>),
    /// The relays of the account now shown, and their reachability.
    Relays(std::collections::BTreeMap<String, bool>),
    /// The daemon we were attached to went away.
    Disconnected,
}

fn main() -> Result<()> {
    sealtor_platform::harden_process();
    let args = Args::parse();
    if let Some(l) = &args.lang
        && i18n::parse(l).is_none()
    {
        bail!("unknown language {l:?}: use `en` or `zh-TW`");
    }
    i18n::set(i18n::detect(args.lang.as_deref()));
    let data_dir = match &args.data_dir {
        Some(d) => d.clone(),
        None => sealtor_platform::default_data_dir()?,
    };
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;

    if !args.no_attach {
        match rt.block_on(RemoteClient::connect(&data_dir)) {
            Ok((remote, events)) => {
                init_log(&data_dir)?;
                return rt.block_on(attached(remote, events));
            }
            Err(e) if ipc::no_daemon(&e) && !args.attach => {}
            Err(e) if ipc::no_daemon(&e) => {
                let at = ipc::endpoint(&data_dir);
                bail!(tr!(
                    "沒有在執行的 daemon（{at}）：先用 `sealtor daemon` 啟動",
                    "no daemon is running ({at}); start one with `sealtor daemon`"
                ))
            }
            Err(e) => {
                let at = ipc::endpoint(&data_dir);
                return Err(e).context(tr!("無法連上 daemon（{at}）", "cannot reach the daemon ({at})"));
            }
        }
    }

    // Everything that may prompt happens before the screen switches to the UI.
    if !Core::is_initialized(&data_dir) {
        create(&args, &data_dir)?;
    }
    let secret = sealtor_app::secret(&data_dir, args.passphrase.as_ref(), false)?;
    init_log(&data_dir)?;
    rt.block_on(run(args, data_dir, secret))
}

/// Logs would corrupt the screen; they go to a file in the data dir.
fn init_log(data_dir: &std::path::Path) -> Result<()> {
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
    Ok(())
}

/// The UI on a running daemon.
async fn attached(remote: RemoteClient, events: mpsc::UnboundedReceiver<Tagged>) -> Result<()> {
    let server = remote.server.clone();
    let remote = Arc::new(remote);
    let api: Arc<dyn Api> = remote.clone();
    let accounts: Arc<dyn Accounts> = remote;
    let info = api.info().await?;
    let mut app = App::new(info.device_name, info.primary, info.mode == Mode::Mobile);
    app.daemon = Some(true);
    app.lines(ui::welcome(&app.device));
    app.note(tr!(
        "已連到背景執行的 daemon（{server}）：關閉介面後裝置仍保持在線",
        "attached to the background daemon ({server}): the device stays online after you quit"
    ));
    let net = api.net_status().await?;
    app.set_net(net);
    ui(&mut app, accounts, api, events).await
}

/// First start in this data dir: create the account (asks for a name and
/// passphrase on the plain terminal).
fn create(args: &Args, data_dir: &std::path::Path) -> Result<()> {
    let dir = data_dir.display();
    println!(
        "{}",
        tr!(
            "SealTor：{dir} 還沒有帳號，現在建立一個。",
            "SealTor: no account in {dir} yet; let's create one."
        )
    );
    let name = match &args.name {
        Some(n) => n.clone(),
        None => {
            print!("{}", trs!("裝置名稱（例如 laptop）：", "Device name (e.g. laptop): "));
            std::io::stdout().flush()?;
            let mut s = String::new();
            std::io::stdin().read_line(&mut s)?;
            s.trim().to_owned()
        }
    };
    if name.is_empty() {
        bail!(trs!("需要裝置名稱", "a device name is required"));
    }
    let secret = if args.keystore {
        sealtor_app::new_keystore_secret(data_dir)?
    } else {
        sealtor_core::DbSecret::passphrase(sealtor_app::prompt_passphrase(
            args.passphrase.as_ref(),
            trs!("設定資料庫密碼", "Set a database passphrase"),
            true,
        )?)
    };
    Core::init(data_dir, &secret, &name).context(trs!("建立帳號失敗", "could not create the account"))?;
    println!(
        "{}",
        tr!(
            "已建立裝置「{name}」。進入介面後請先用 /recovery 抄下救援詞。",
            "Created device \"{name}\". First thing inside: write down your recovery phrase with /recovery."
        )
    );
    Ok(())
}

async fn run(args: Args, data_dir: PathBuf, secret: sealtor_core::DbSecret) -> Result<()> {
    let mode = if args.mobile { Mode::Mobile } else { Mode::Full };
    let lazy = Arc::new(LazyTransport::default());
    let (core, events) = Core::open(CoreConfig {
        data_dir: data_dir.clone(),
        secret,
        transport: lazy.clone(),
        mode,
    })
    .context("cannot open database (wrong passphrase?)")?;
    let local = Local::new(Arc::new(core), events);
    let profiles = Profiles::open(local.clone(), lazy.clone())
        .await
        .context("cannot open the personas")?;
    let events = profiles.events();
    let api: Arc<dyn Api> = local.clone();
    let accounts: Arc<dyn Accounts> = profiles.clone();

    let info = api.info().await?;
    let mut app = App::new(info.device_name, info.primary, args.mobile);
    app.lines(ui::welcome(&app.device));
    let tor = args.transport == TransportKind::Tor;
    if tor {
        app.net.tor = Tor::Starting(0, tr!("啟動中", "starting"));
    } else {
        app.warn(trs!(
            "TCP 開發模式：不匿名，只能用在本機測試",
            "TCP development mode: NOT anonymous, for local testing only"
        ));
    }
    // Network: Tor (or TCP), then the relay, then start. Progress arrives as events.
    {
        let (profiles, lazy) = (profiles.clone(), lazy.clone());
        let cfg = sealtor_app::NetConfig {
            data_dir,
            tor,
            listen: args.listen,
            advertise: args.advertise,
            relay: args.relay,
            arti_config: args.arti_config,
        };
        tokio::spawn(async move { sealtor_app::start_network(&profiles, &lazy, cfg).await });
    }

    let result = ui(&mut app, accounts, api, events).await;
    profiles.pause_all().await?;
    result
}

/// Runs the screen until the user quits.
async fn ui(
    app: &mut App,
    accounts: Arc<dyn Accounts>,
    api: Arc<dyn Api>,
    mut events: mpsc::UnboundedReceiver<Tagged>,
) -> Result<()> {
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
    {
        let tx = tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                if tx.send(Msg::App(ev)).is_err() {
                    return;
                }
            }
            // In process the channel lives as long as the UI; it only ends
            // when a daemon connection does.
            let _ = tx.send(Msg::Disconnected);
        });
    }
    match commands::contact_names(api.as_ref()).await {
        Ok(c) => app.contacts = c,
        Err(e) => app.error(format!("{e:#}")),
    }
    app.personas = accounts.personas().await.unwrap_or_default();
    for p in app.personas.clone() {
        if let Ok(a) = accounts.account(Some(&p.id)) {
            app.set_group(&p.id, a.group_info().await.unwrap_or_default());
        }
    }

    let mut term = ratatui::init();
    // Mouse: a click copies underlined text, the wheel scrolls. (Selecting
    // text then needs Shift in most terminals.)
    let _ = execute!(std::io::stdout(), EnableBracketedPaste, EnableMouseCapture);
    let result = ui_loop(&mut term, app, &accounts, api, &tx, &mut rx).await;
    let _ = execute!(std::io::stdout(), DisableBracketedPaste, DisableMouseCapture);
    ratatui::restore();
    result
}

async fn ui_loop(
    term: &mut ratatui::DefaultTerminal,
    app: &mut App,
    accounts: &Arc<dyn Accounts>,
    mut api: Arc<dyn Api>,
    tx: &mpsc::UnboundedSender<Msg>,
    rx: &mut mpsc::UnboundedReceiver<Msg>,
) -> Result<()> {
    let api = &mut api;
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    // While a persona is shown, it fetches often (renewed every two minutes).
    let mut focused: Option<tokio::time::Instant> = None;
    loop {
        term.draw(|f| ui::draw(f, app))?;
        if let Some(text) = app.clipboard.take() {
            copy_to_clipboard(&text);
        }
        let page = term.size().map(|s| s.height.saturating_sub(6) as usize).unwrap_or(10);
        let msg = tokio::select! {
            m = rx.recv() => match m { Some(m) => m, None => return Ok(()) },
            _ = tick.tick() => {
                // The persona shown, and the one whose group is the open
                // conversation, fetch often (renewed every two minutes).
                let on_screen: Vec<String> = app.persona.iter().map(|p| p.id.clone()).chain(app.chat_group()).collect();
                if !on_screen.is_empty() && focused.is_none_or(|t| t.elapsed() > Duration::from_secs(120)) {
                    focused = Some(tokio::time::Instant::now());
                    for id in on_screen {
                        if let Ok(a) = accounts.account(Some(&id)) {
                            tokio::spawn(async move { a.focus().await });
                        }
                    }
                }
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
                Action::Run(line) => spawn(app, accounts, api, tx, line, None),
                Action::Send { to, text } => spawn(app, accounts, api, tx, text, Some(to)),
            },
            Msg::Term(TermEvent::Paste(s)) => app.paste(&s),
            Msg::Term(TermEvent::Mouse(m)) => match m.kind {
                MouseEventKind::Down(MouseButton::Left) => app.click(m.row),
                MouseEventKind::ScrollUp => app.scroll += 3,
                MouseEventKind::ScrollDown => app.scroll = app.scroll.saturating_sub(3),
                _ => {}
            },
            Msg::Term(_) => {}
            Msg::App(ev) => {
                if let Some(id) = &ev.persona
                    && matches!(
                        ev.event,
                        AppEvent::Core(Event::GroupUpdated { .. } | Event::GroupJoined { .. })
                    )
                {
                    refresh_group(accounts, id, tx);
                }
                let persona_sync = match &ev.event {
                    AppEvent::Core(Event::PersonaAdded { .. }) => Some(None),
                    AppEvent::Core(Event::PersonaRemoved { id, .. }) => Some(Some(id.clone())),
                    _ => None,
                };
                if app.tagged(ev) {
                    refresh_contacts(api, tx);
                }
                if let Some(removed) = persona_sync {
                    // Deleted elsewhere while shown: back to the main account.
                    if removed.is_some() && app.persona.as_ref().map(|p| &p.id) == removed.as_ref() {
                        *api = accounts.account(None)?;
                        app.switch(None);
                        refresh_contacts(api, tx);
                        refresh_relays(api, tx);
                    }
                    refresh_personas(accounts, tx);
                }
            }
            Msg::Done(res) => {
                app.busy = app.busy.saturating_sub(1);
                match res {
                    Ok(outs) => {
                        for o in outs {
                            match o {
                                Out::Switch(to) => match accounts.account(to.as_ref().map(|p| p.id.as_str())) {
                                    Ok(a) => {
                                        *api = a;
                                        if let Some(p) = &to {
                                            refresh_group(accounts, &p.id, tx);
                                        }
                                        app.switch(to);
                                        focused = None;
                                        refresh_contacts(api, tx);
                                        refresh_relays(api, tx);
                                    }
                                    Err(e) => app.error(format!("{e:#}")),
                                },
                                Out::GroupChanged => {
                                    for p in &app.personas {
                                        refresh_group(accounts, &p.id, tx);
                                    }
                                }
                                Out::Personas(p) => {
                                    for x in &p {
                                        refresh_group(accounts, &x.id, tx);
                                    }
                                    app.apply(Out::Personas(p));
                                }
                                o => app.apply(o),
                            }
                        }
                    }
                    Err(e) => app.error(format!("{e:#}")),
                }
            }
            Msg::Contacts(c) => app.apply(Out::Contacts(c)),
            Msg::Relays(r) => app.net.relays = r,
            Msg::Personas(p) => {
                for x in &p {
                    refresh_group(accounts, &x.id, tx);
                }
                app.personas = p;
            }
            Msg::Group(id, g) => app.set_group(&id, g),
            Msg::Disconnected => {
                if app.daemon == Some(true) {
                    app.daemon = Some(false);
                    app.net.started = false;
                    app.error(trs!(
                        "與 daemon 的連線中斷：daemon 已停止。重新啟動 daemon 後再開一次介面",
                        "lost the connection to the daemon (it stopped); restart it, then open the UI again"
                    ));
                }
            }
        }
    }
}

/// Runs a command (or, with `to`, sends a message) in the background.
fn spawn(
    app: &mut App,
    accounts: &Arc<dyn Accounts>,
    api: &Arc<dyn Api>,
    tx: &mpsc::UnboundedSender<Msg>,
    line: String,
    to: Option<String>,
) {
    app.busy += 1;
    // A group conversation (`#label`) runs on its persona, whatever account is
    // shown; commands see it as GROUP_CHAT, and their output goes back to `#label`.
    let (cmd, rest) = line.split_once(' ').unwrap_or((&line, ""));
    // `/chat #club`, `/files #club`: a group named outright.
    let named = matches!(cmd, "/chat" | "/files")
        .then(|| app.group_of(rest.trim()))
        .flatten();
    // Only what concerns the open group follows it; other commands (/chat
    // bob, /contacts, …) stay with the account shown.
    let follows = matches!(cmd, "/group" | "/file" | "/save") || (cmd == "/files" && rest.trim().is_empty());
    let target = match &to {
        Some(t) => app.group_of(t),
        None if named.is_some() => named.clone(),
        None if follows => app.chat_group(),
        None => None,
    };
    let key = target.as_ref().map(|id| app.group_key(id));
    let (api, chat, line) = match (&target, accounts.account(target.as_deref())) {
        (Some(_), Ok(persona)) => {
            let line = if named.is_some() {
                format!("{cmd} {}", app::GROUP_CHAT)
            } else {
                line
            };
            (persona, Some(app::GROUP_CHAT.to_owned()), line)
        }
        _ => (api.clone(), app.chat.clone(), line),
    };
    let tx = tx.clone();
    let (accounts, current) = (accounts.clone(), app.persona.as_ref().map(|p| p.id.clone()));
    tokio::spawn(async move {
        let res = match to {
            Some(_) if key.is_some() => commands::group_send(api.as_ref(), &line).await.map(|o| vec![o]),
            Some(to) => commands::send(api.as_ref(), &to, &line).await.map(|o| vec![o]),
            None => {
                let (cmd, rest) = line.split_once(' ').unwrap_or((&line, ""));
                match cmd {
                    "/persona" => commands::persona(accounts.as_ref(), current.as_deref(), rest.trim()).await,
                    "/group" => commands::group(accounts.as_ref(), api.as_ref(), rest.trim()).await,
                    _ => commands::run(api, chat, line).await,
                }
            }
        };
        let res = match &key {
            Some(key) => res.map(|outs| outs.into_iter().map(|o| to_group_key(o, key)).collect()),
            None => res,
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

fn refresh_personas(accounts: &Arc<dyn Accounts>, tx: &mpsc::UnboundedSender<Msg>) {
    let (accounts, tx) = (accounts.clone(), tx.clone());
    tokio::spawn(async move {
        if let Ok(p) = accounts.personas().await {
            let _ = tx.send(Msg::Personas(p));
        }
    });
}

/// Output about "the group" (GROUP_CHAT) as the conversation `key`.
fn to_group_key(o: Out, key: &str) -> Out {
    let fix = |s: String| if s == app::GROUP_CHAT { key.to_owned() } else { s };
    match o {
        Out::Chat(c) => Out::Chat(fix(c)),
        Out::Entries(es) => Out::Entries(
            es.into_iter()
                .map(|e| match e {
                    app::Entry::Msg {
                        time,
                        who,
                        peer,
                        body,
                        status,
                        id,
                    } => app::Entry::Msg {
                        time,
                        who,
                        peer: fix(peer),
                        body,
                        status,
                        id,
                    },
                    e => e,
                })
                .collect(),
        ),
        o => o,
    }
}

fn refresh_group(accounts: &Arc<dyn Accounts>, persona: &str, tx: &mpsc::UnboundedSender<Msg>) {
    let (tx, id) = (tx.clone(), persona.to_owned());
    let Ok(api) = accounts.account(Some(persona)) else {
        return;
    };
    tokio::spawn(async move {
        if let Ok(g) = api.group_info().await {
            let _ = tx.send(Msg::Group(id, g));
        }
    });
}

fn refresh_relays(api: &Arc<dyn Api>, tx: &mpsc::UnboundedSender<Msg>) {
    let (api, tx) = (api.clone(), tx.clone());
    tokio::spawn(async move {
        if let Ok(s) = api.net_status().await {
            let _ = tx.send(Msg::Relays(s.relays));
        }
    });
}

fn refresh_contacts(api: &Arc<dyn Api>, tx: &mpsc::UnboundedSender<Msg>) {
    let (api, tx) = (api.clone(), tx.clone());
    tokio::spawn(async move {
        if let Ok(c) = commands::contact_names(api.as_ref()).await {
            let _ = tx.send(Msg::Contacts(c));
        }
    });
}
