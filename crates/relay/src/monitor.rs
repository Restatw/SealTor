//! `sealtor-relay monitor`: the relay's management screen, read once a
//! second from its admin socket. Tabs: overview (health, warnings, use),
//! traffic (the last hour or day), settings (changed in `relay.toml`, then
//! reloaded), access (private mode and its code) and the recent log.

use crate::admin;
use crate::edit::{self, Field};
use crate::history::Bucket;
use crate::logring::LogLine;
use crate::status::{Severity, Status, size, span, unix_now};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Bar, BarChart, BarGroup, Block, LineGauge, Paragraph, Sparkline, Tabs, Wrap};
use std::collections::VecDeque;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(1);
/// History, log and config file are read again this often.
const SLOW_EVERY: Duration = Duration::from_secs(10);
/// Per-second samples kept for the live rates.
const WINDOW: usize = 120;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab {
    #[default]
    Overview,
    Traffic,
    Settings,
    Access,
    Log,
}

impl Tab {
    const ALL: [Tab; 5] = [Tab::Overview, Tab::Traffic, Tab::Settings, Tab::Access, Tab::Log];

    fn title(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Traffic => "Traffic",
            Tab::Settings => "Settings",
            Tab::Access => "Access",
            Tab::Log => "Log",
        }
    }

    fn index(self) -> usize {
        Tab::ALL.iter().position(|t| *t == self).unwrap_or(0)
    }
}

/// Something that needs a yes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confirm {
    MakePrivate,
    MakeOpen,
    NewCode,
}

/// What a key asks the loop to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Quit,
    Reload,
    SelfTest,
    Save(Field, u64),
    SetAccess(bool),
    NewCode,
    Copy(String),
    Refresh,
}

#[derive(Default)]
pub struct Monitor {
    pub tab: Tab,
    /// The latest reading, or why there is none.
    last: Option<Result<Status, String>>,
    live: VecDeque<(Instant, Status)>,
    history: Vec<Bucket>,
    logs: Vec<LogLine>,
    /// The config file as the relay would read it now (or why it cannot).
    file: Option<Result<crate::config::Settings, String>>,
    /// The access code on disk, if any.
    code: Option<sealtor_proto::AccessCode>,
    /// (text, is an error).
    message: Option<(String, bool)>,
    /// Traffic: the last day instead of the last hour.
    day: bool,
    /// Settings: the selected field and the value being typed.
    selected: usize,
    editing: Option<String>,
    /// Access: show the code.
    reveal: bool,
    confirm: Option<Confirm>,
    /// Log: lines scrolled up from the bottom.
    scroll: usize,
}

impl Monitor {
    pub fn record(&mut self, at: Instant, r: anyhow::Result<Status>) {
        match r {
            Ok(s) => {
                // A restarted relay starts its counters again.
                if self.live.back().is_some_and(|(_, p)| p.started_unix != s.started_unix) {
                    self.live.clear();
                }
                self.live.push_back((at, s.clone()));
                if self.live.len() > WINDOW {
                    self.live.pop_front();
                }
                self.last = Some(Ok(s));
            }
            Err(e) => self.last = Some(Err(format!("{e:#}"))),
        }
    }

    pub fn set_history(&mut self, h: Vec<Bucket>) {
        self.history = h;
    }

    pub fn set_logs(&mut self, l: Vec<LogLine>) {
        self.logs = l;
    }

    /// Reads the config file the relay uses.
    pub fn read_file(&mut self) {
        let Some(path) = self.config_path() else {
            self.file = None;
            return;
        };
        self.file = Some(edit::read(&path).map_err(|e| format!("{e:#}")));
        self.code = edit::current_code(&path);
    }

    fn status(&self) -> Option<&Status> {
        self.last.as_ref().and_then(|r| r.as_ref().ok())
    }

    fn config_path(&self) -> Option<PathBuf> {
        self.status().and_then(|s| s.config_file.as_ref()).map(PathBuf::from)
    }

    fn say(&mut self, text: impl Into<String>, error: bool) {
        self.message = Some((text.into(), error));
    }

    /// Per minute over the kept samples: (deposits, fetches, refused).
    fn rates(&self) -> Option<(f64, f64, f64)> {
        let ((t0, a), (t1, b)) = (self.live.front()?, self.live.back()?);
        let secs = t1.duration_since(*t0).as_secs_f64();
        if secs < 0.5 {
            return None;
        }
        let per_min = |x: u64, y: u64| y.saturating_sub(x) as f64 * 60.0 / secs;
        Some((
            per_min(a.deposits, b.deposits),
            per_min(a.fetches, b.fetches),
            per_min(a.refused(), b.refused()),
        ))
    }

    /// Handles a key; returns what the loop must do, if anything.
    pub fn key(&mut self, k: KeyEvent) -> Option<Action> {
        if k.code == KeyCode::Char('c') && k.modifiers.contains(KeyModifiers::CONTROL) {
            return Some(Action::Quit);
        }
        // Typing a value.
        if let Some(buf) = self.editing.as_mut() {
            match k.code {
                KeyCode::Char(c) if c.is_ascii_digit() && buf.len() < 9 => buf.push(c),
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Esc => self.editing = None,
                KeyCode::Enter => {
                    let field = Field::ALL[self.selected];
                    let text = self.editing.take().unwrap_or_default();
                    return match text.parse() {
                        Ok(v) => Some(Action::Save(field, v)),
                        Err(_) => {
                            self.say("type a number", true);
                            None
                        }
                    };
                }
                _ => {}
            }
            return None;
        }
        // A question waiting for y/n.
        if let Some(c) = self.confirm.take() {
            return match k.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => Some(match c {
                    Confirm::MakePrivate => Action::SetAccess(true),
                    Confirm::MakeOpen => Action::SetAccess(false),
                    Confirm::NewCode => Action::NewCode,
                }),
                _ => {
                    self.say("cancelled", false);
                    None
                }
            };
        }
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return Some(Action::Quit),
            KeyCode::Char(c @ '1'..='5') => self.tab = Tab::ALL[c as usize - '1' as usize],
            KeyCode::Tab => self.tab = Tab::ALL[(self.tab.index() + 1) % Tab::ALL.len()],
            KeyCode::BackTab => self.tab = Tab::ALL[(self.tab.index() + Tab::ALL.len() - 1) % Tab::ALL.len()],
            KeyCode::Char('r') => return Some(Action::Reload),
            KeyCode::Char('t') => return Some(Action::SelfTest),
            KeyCode::Char('a') => return self.status().map(|s| Action::Copy(s.address.clone())),
            _ => return self.tab_key(k.code),
        }
        // The tabs that show the history, the log or the file: read them now.
        matches!(self.tab, Tab::Traffic | Tab::Log | Tab::Settings | Tab::Access).then_some(Action::Refresh)
    }

    fn tab_key(&mut self, code: KeyCode) -> Option<Action> {
        match (self.tab, code) {
            (Tab::Traffic, KeyCode::Char('h')) => self.day = !self.day,
            (Tab::Settings, KeyCode::Up) => self.selected = self.selected.saturating_sub(1),
            (Tab::Settings, KeyCode::Down) => self.selected = (self.selected + 1).min(Field::ALL.len() - 1),
            (Tab::Settings, KeyCode::Enter) => {
                if self.config_path().is_none() {
                    self.say("the relay runs without a config file: nothing to change here", true);
                } else {
                    self.editing = Some(String::new());
                }
            }
            (Tab::Access, KeyCode::Char('p')) => {
                let private = self.status().is_some_and(|s| s.private);
                self.confirm = Some(if private {
                    Confirm::MakeOpen
                } else {
                    Confirm::MakePrivate
                });
            }
            (Tab::Access, KeyCode::Char('n')) => self.confirm = Some(Confirm::NewCode),
            (Tab::Access, KeyCode::Char('v')) => self.reveal = !self.reveal,
            (Tab::Access, KeyCode::Char('c')) => {
                return match self.code {
                    Some(c) => Some(Action::Copy(sealtor_proto::access_code_text(&c))),
                    None => {
                        self.say("there is no access code yet: p makes the relay private", true);
                        None
                    }
                };
            }
            (Tab::Log, KeyCode::Up) => self.scroll = (self.scroll + 1).min(self.logs.len()),
            (Tab::Log, KeyCode::Down) => self.scroll = self.scroll.saturating_sub(1),
            (Tab::Log, KeyCode::PageUp) => self.scroll = (self.scroll + 10).min(self.logs.len()),
            (Tab::Log, KeyCode::PageDown) => self.scroll = self.scroll.saturating_sub(10),
            (Tab::Log, KeyCode::End) => self.scroll = 0,
            _ => {}
        }
        None
    }

    /// Does the file part of an action (the loop then reloads the relay).
    /// Returns what to say.
    pub fn apply_to_file(&mut self, a: &Action) -> anyhow::Result<String> {
        let Some(path) = self.config_path() else {
            anyhow::bail!("the relay runs without a config file");
        };
        let said = match a {
            Action::Save(field, v) => {
                edit::set(&path, *field, *v)?;
                format!("{} set to {v} {}", field.label(), field.unit())
            }
            Action::SetAccess(true) => {
                edit::set_access(&path, true)?;
                "the relay is private now: new mailboxes need the code (Access tab)".into()
            }
            Action::SetAccess(false) => {
                edit::set_access(&path, false)?;
                "the relay is open to everyone now".into()
            }
            Action::NewCode => {
                let s = edit::read(&path)?;
                edit::ensure_code(&s.access_code_file, true)?;
                "new access code made: give it to your users (mailboxes already open keep working)".into()
            }
            _ => String::new(),
        };
        self.read_file();
        Ok(said)
    }
}

// ------------------------------------------------------------ drawing

fn ratio(used: usize, max: usize) -> f64 {
    if max == 0 {
        0.0
    } else {
        (used as f64 / max as f64).clamp(0.0, 1.0)
    }
}

fn level_color(r: f64) -> Color {
    if r >= 0.9 {
        Color::Red
    } else if r >= 0.7 {
        Color::Yellow
    } else {
        Color::Green
    }
}

fn line_gauge<'a>(label: &'a str, used: usize, max: usize, text: String) -> LineGauge<'a> {
    let r = ratio(used, max);
    LineGauge::default()
        .label(Line::from(vec![
            format!(" {label:<16}").into(),
            format!("{text:<34}").into(),
        ]))
        .ratio(r)
        .filled_style(Style::default().fg(level_color(r)))
        .unfilled_style(Style::default().fg(Color::DarkGray))
}

/// `HH:MM` (UTC) of a time.
fn hhmm(unix: u64) -> String {
    format!("{:02}:{:02}", unix / 3600 % 24, unix / 60 % 60)
}

fn ago(unix: u64) -> String {
    let secs = unix_now().saturating_sub(unix);
    if secs < 60 {
        "just now".into()
    } else {
        format!("{} ago", span(secs))
    }
}

pub fn render(f: &mut Frame, m: &Monitor) {
    let [head, tabs, body, foot] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Length(1),
        Constraint::Min(0),
        Constraint::Length(1),
    ])
    .areas(f.area());
    render_foot(f, m, foot);
    let s = match &m.last {
        None => {
            f.render_widget(Paragraph::new(" connecting…"), head);
            return;
        }
        Some(Err(e)) => {
            let text = vec![
                Line::from(" sealtor-relay — NOT REACHABLE".red().bold()),
                Line::from(format!(" {e}")),
                Line::from(" retrying every second…".dim()),
            ];
            f.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }), body);
            return;
        }
        Some(Ok(s)) => s,
    };
    render_head(f, s, head);
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .enumerate()
        .map(|(i, t)| Line::from(format!(" {} {} ", i + 1, t.title())))
        .collect();
    f.render_widget(
        Tabs::new(titles)
            .select(m.tab.index())
            .highlight_style(Style::default().reversed().bold())
            .divider(""),
        tabs,
    );
    match m.tab {
        Tab::Overview => render_overview(f, m, s, body),
        Tab::Traffic => render_traffic(f, m, body),
        Tab::Settings => render_settings(f, m, s, body),
        Tab::Access => render_access(f, m, s, body),
        Tab::Log => render_log(f, m, body),
    }
}

fn render_head(f: &mut Frame, s: &Status, area: Rect) {
    let up = span(s.updated_unix.saturating_sub(s.started_unix));
    let mut first = vec![
        format!(" sealtor-relay {} ", s.version).bold(),
        " ● running ".green(),
        format!(" up {up}  ").into(),
    ];
    if s.private {
        first.push(" private ".magenta().bold());
    }
    f.render_widget(
        Paragraph::new(vec![
            Line::from(first),
            Line::from(format!(" {}", s.address)).style(Style::default().add_modifier(Modifier::DIM)),
        ]),
        area,
    );
}

fn render_foot(f: &mut Frame, m: &Monitor, area: Rect) {
    let mut spans: Vec<Span> = Vec::new();
    let mut key = |k: &'static str, what: &'static str| {
        spans.push(format!(" {k} ").reversed());
        spans.push(format!(" {what} ").into());
    };
    if m.editing.is_some() {
        key("Enter", "save & reload");
        key("Esc", "cancel");
    } else if m.confirm.is_some() {
        key("y", "yes");
        key("other", "no");
    } else {
        match m.tab {
            Tab::Traffic => key("h", if m.day { "last hour" } else { "last day" }),
            Tab::Settings => key("↑↓ Enter", "change"),
            Tab::Access => {
                key("p", "private/open");
                key("n", "new code");
                key("v", "show");
                key("c", "copy");
            }
            Tab::Log => key("↑↓ PgUp", "scroll"),
            Tab::Overview => key("a", "copy address"),
        }
        key("t", "self-test");
        key("r", "reload");
        key("1-5", "tab");
        key("q", "quit");
    }
    let mut line = Line::from(spans);
    if let Some((text, error)) = &m.message {
        let style = if *error {
            Style::default().red()
        } else {
            Style::default().italic()
        };
        line.push_span(Span::styled(format!(" {text}"), style));
    }
    f.render_widget(Paragraph::new(line), area);
}

fn render_overview(f: &mut Frame, m: &Monitor, s: &Status, area: Rect) {
    let warnings = s.warnings();
    // Rows the warnings take once wrapped (" ! " before each, borders around).
    let width = area.width.saturating_sub(2).max(1) as usize;
    let rows: usize = warnings
        .iter()
        .map(|(_, t)| (t.chars().count() + 3).div_ceil(width))
        .sum::<usize>()
        .max(1);
    let [health, warn, gauges, rates] = Layout::vertical([
        Constraint::Length(6),
        Constraint::Length((rows + 2) as u16),
        Constraint::Length(6),
        Constraint::Min(0),
    ])
    .areas(area);

    let ok = |t: &str| Span::from(format!("✓ {t}")).green();
    let bad = |t: String| Span::from(format!("✗ {t}")).red().bold();
    let onion = match (&s.onion_state, s.onion_reachable) {
        (None, _) if s.transport == "tcp" => Span::from("plain TCP (development)").yellow(),
        (None, _) => Span::from("unknown").dim(),
        (Some(st), Some(true)) => ok(st),
        (Some(st), _) => bad(st.clone()),
    };
    let reach = if s.self_test_running {
        Span::from("testing… (a fresh circuit can take up to two minutes)").yellow()
    } else {
        match &s.self_test {
            Some(t) if t.ok => ok(&format!(
                "reached it from outside in {:.1} s, {}",
                t.secs,
                ago(t.at_unix)
            )),
            Some(t) => bad(format!(
                "{} ({})",
                t.error.as_deref().unwrap_or("failed"),
                ago(t.at_unix)
            )),
            None => Span::from("not tested yet: press t").dim(),
        }
    };
    let access = if s.private {
        Span::from(format!(
            "private: new mailboxes need the code ({} wrong codes)",
            s.refused_access
        ))
    } else {
        Span::from("open: anyone may open a mailbox")
    };
    let row = |k: &'static str, v: Span<'static>| Line::from(vec![format!(" {k:<20}").dim(), v]);
    f.render_widget(
        Paragraph::new(vec![
            row("Relay", ok("running")),
            row("Onion service", onion),
            row("Reachable", reach),
            row("Access", access),
        ])
        .block(Block::bordered().title(" Health ")),
        health,
    );

    let lines: Vec<Line> = if warnings.is_empty() {
        vec![Line::from(" ✓ nothing to worry about").green()]
    } else {
        warnings
            .iter()
            .map(|(sev, t)| match sev {
                Severity::Problem => Line::from(format!(" ✗ {t}")).red().bold(),
                Severity::Warning => Line::from(format!(" ! {t}")).yellow(),
                Severity::Note => Line::from(format!(" · {t}")).dim(),
            })
            .collect()
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(" Warnings ")),
        warn,
    );

    let block = Block::bordered().title(" Use ");
    let inner = block.inner(gauges);
    f.render_widget(block, gauges);
    let rows = Layout::vertical([Constraint::Length(1); 4]).split(inner);
    f.render_widget(
        line_gauge(
            "Mailboxes",
            s.mailboxes,
            s.max_mailboxes,
            format!(
                "{} / {} ({} reserved each)",
                s.mailboxes,
                s.max_mailboxes,
                size(s.floor)
            ),
        ),
        rows[0],
    );
    f.render_widget(
        line_gauge(
            "Shared space",
            s.shared_bytes,
            s.shared_budget,
            format!("{} / {}", size(s.shared_bytes), size(s.shared_budget)),
        ),
        rows[1],
    );
    f.render_widget(
        line_gauge(
            "Stored in total",
            s.bytes,
            s.max_total_bytes,
            format!("{} / {}", size(s.bytes), size(s.max_total_bytes)),
        ),
        rows[2],
    );
    f.render_widget(
        line_gauge(
            "Connections",
            s.connections,
            s.max_connections,
            format!(
                "{} / {} ({} dropped)",
                s.connections, s.max_connections, s.dropped_connections
            ),
        ),
        rows[3],
    );

    let now = match m.rates() {
        Some((d, fe, r)) => format!(" Right now, per minute: {d:.0} deposits, {fe:.0} fetches, {r:.0} refused"),
        None => " Right now: measuring…".into(),
    };
    let [text, chart] = Layout::vertical([Constraint::Length(2), Constraint::Min(0)]).areas(rates);
    f.render_widget(
        Paragraph::new(vec![
            Line::from(now),
            Line::from(format!(
                " Since start: {} deposits, {} fetches, {} refused",
                s.deposits,
                s.fetches,
                s.refused() + s.refused_access
            ))
            .dim(),
        ]),
        text,
    );
    // The day at a glance, when there is room (details in the Traffic tab).
    if chart.height >= 4 && !m.history.is_empty() {
        let data: Vec<u64> = m.history.iter().map(|b| b.deposits + b.fetches).collect();
        let width = chart.width.saturating_sub(2) as usize;
        let shown = &data[data.len().saturating_sub(width)..];
        f.render_widget(
            Sparkline::default()
                .block(Block::bordered().title(" Deposits and fetches, five minutes at a time (2: details) "))
                .data(shown)
                .style(Style::default().fg(Color::Cyan)),
            chart,
        );
    }
}

fn render_traffic(f: &mut Frame, m: &Monitor, area: Rect) {
    let take = if m.day { m.history.len() } else { 13 };
    let b = &m.history[m.history.len().saturating_sub(take)..];
    let [title, charts, axis] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(0), Constraint::Length(1)]).areas(area);
    let what = if m.day { "the last 24 hours" } else { "the last hour" };
    f.render_widget(
        Paragraph::new(format!(
            " {what}, in five-minute steps (UTC); the relay keeps a day, in memory only"
        ))
        .dim(),
        title,
    );
    if b.is_empty() {
        f.render_widget(
            Paragraph::new(" no history yet: the first step fills in five minutes"),
            charts,
        );
        return;
    }
    let series: [(&str, Vec<u64>, Color); 4] = [
        ("Deposits", b.iter().map(|x| x.deposits).collect(), Color::Cyan),
        ("Fetches", b.iter().map(|x| x.fetches).collect(), Color::Blue),
        (
            "Refused",
            b.iter().map(|x| x.refused + x.refused_access).collect(),
            Color::Red,
        ),
        (
            "Peak connections",
            b.iter().map(|x| x.peak_connections as u64).collect(),
            Color::Magenta,
        ),
    ];
    let rows = Layout::vertical([Constraint::Ratio(1, 4); 4]).split(charts);
    for ((name, data, color), area) in series.iter().zip(rows.iter()) {
        let total: u64 = data.iter().sum();
        let max = data.iter().copied().max().unwrap_or(0);
        let title = if *name == "Peak connections" {
            format!(" {name}: up to {max} ")
        } else {
            format!(" {name}: {total} in all, up to {max} per step ")
        };
        let block = Block::bordered().title(title);
        if m.day {
            let width = area.width.saturating_sub(2) as usize;
            let shown = &data[data.len().saturating_sub(width)..];
            f.render_widget(
                Sparkline::default()
                    .block(block)
                    .data(shown)
                    .style(Style::default().fg(*color)),
                *area,
            );
        } else {
            let bars: Vec<Bar> = data
                .iter()
                .map(|v| {
                    Bar::default()
                        .value(*v)
                        .text_value(if *v == 0 { String::new() } else { v.to_string() })
                })
                .collect();
            let width = (area.width.saturating_sub(2) / bars.len().max(1) as u16)
                .saturating_sub(1)
                .clamp(1, 8);
            f.render_widget(
                BarChart::default()
                    .block(block)
                    .data(BarGroup::default().bars(&bars))
                    .bar_width(width)
                    .bar_gap(1)
                    .bar_style(Style::default().fg(*color))
                    .value_style(Style::default().fg(Color::Black).bg(*color)),
                *area,
            );
        }
    }
    let first = b
        .first()
        .map(|x| x.end_unix.saturating_sub(crate::history::BUCKET_SECS));
    f.render_widget(
        Paragraph::new(format!(
            " from {} to now ({} UTC)",
            first.map(hhmm).unwrap_or_default(),
            hhmm(unix_now())
        ))
        .dim(),
        axis,
    );
}

fn render_settings(f: &mut Frame, m: &Monitor, s: &Status, area: Rect) {
    let running = |field: Field| -> u64 {
        match field {
            Field::MaxTotalMib => (s.max_total_bytes / (1024 * 1024)) as u64,
            Field::MaxMailboxMib => (s.max_mailbox_bytes / (1024 * 1024)) as u64,
            Field::MailboxFloorKib => (s.floor / 1024) as u64,
            Field::TtlHours => s.ttl_secs / 3600,
        }
    };
    let mut lines = vec![
        Line::from(match &s.config_file {
            Some(p) => format!(" Config file {p}"),
            None => " The relay runs without a config file: its settings come from the command line".into(),
        })
        .dim(),
        Line::from(""),
        Line::from(format!(
            " {:<2}{:<26}{:>14}{:>14}",
            "", "Setting", "running", "in the file"
        ))
        .bold(),
    ];
    let file = m.file.as_ref().and_then(|r| r.as_ref().ok());
    let mut differs = false;
    for (i, field) in Field::ALL.iter().enumerate() {
        let now = running(*field);
        let in_file = file.map(|f| field.of(f));
        let mark = if i == m.selected { "▸ " } else { "  " };
        let file_text = in_file
            .map(|v| format!("{v} {}", field.unit()))
            .unwrap_or_else(|| "—".into());
        let mut l = Line::from(format!(
            " {mark}{:<26}{:>14}{:>14}",
            field.label(),
            format!("{now} {}", field.unit()),
            file_text
        ));
        if in_file.is_some_and(|v| v != now) {
            differs = true;
            l = l.yellow();
        }
        if i == m.selected {
            l = l.bold();
        }
        lines.push(l);
    }
    if let Some(f) = file
        && let Ok(l) = f.limits()
    {
        lines.push(
            Line::from(format!(
                "   → room for {} mailboxes; half the memory is kept for their reserved space",
                l.max_mailboxes
            ))
            .dim(),
        );
    }
    if differs {
        lines.push(Line::from(
            " Yellow: the file differs from the running relay. r reloads it (a value given on the command line wins over the file).",
        )
        .yellow());
    }
    if let Some(Err(e)) = &m.file {
        lines.push(Line::from(format!(" cannot read the config file: {e}")).red());
    }
    lines.push(Line::from(""));
    if let Some(buf) = &m.editing {
        let field = Field::ALL[m.selected];
        let (lo, hi) = field.range();
        lines.push(Line::from(vec![
            format!(" New value for {} ({lo}–{hi} {}): ", field.label(), field.unit()).into(),
            format!("{buf}▏").bold(),
        ]));
    } else {
        lines.push(Line::from(" ↑↓ choose, Enter changes it in the file and reloads the relay").dim());
    }
    if let Some(f) = file {
        lines.push(Line::from(""));
        lines
            .push(Line::from(" Need a restart to change (edit the file, then systemctl restart sealtor-relay):").dim());
        let key = f
            .hs_key_file
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "—".into());
        for (k, v) in [
            ("transport", format!("{:?}", f.transport).to_lowercase()),
            ("state directory", f.state_dir.display().to_string()),
            ("onion key file", key),
        ] {
            lines.push(Line::from(format!("   {k:<18}{v}")).dim());
        }
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_access(f: &mut Frame, m: &Monitor, s: &Status, area: Rect) {
    let day_refused: u64 = m.history.iter().map(|b| b.refused_access).sum();
    let mode = if s.private {
        Line::from(vec![
            " Mode     ".dim(),
            "private".magenta().bold(),
            ": new mailboxes need the access code".into(),
        ])
    } else {
        Line::from(vec![
            " Mode     ".dim(),
            "open".green().bold(),
            ": anyone may open a mailbox".into(),
        ])
    };
    let code = match (m.code, m.reveal) {
        (Some(c), true) => sealtor_proto::access_code_text(&c),
        (Some(_), false) => "sealtor-relay-code1:•••••••••••••••• (v shows it)".into(),
        (None, _) => "none yet".into(),
    };
    let mut lines = vec![
        mode,
        Line::from(vec![" Code     ".dim(), code.into()]),
        Line::from(vec![
            " Refused  ".dim(),
            format!(
                "{} wrong or missing codes since start, {day_refused} in the last day",
                s.refused_access
            )
            .into(),
        ]),
        Line::from(""),
        Line::from(" Deposits into mailboxes that are already open never need the code, so people").dim(),
        Line::from(" can always write to your users. A wrong code closes the connection.").dim(),
        Line::from(" A new code: mailboxes already open keep working; new users need the new one.").dim(),
    ];
    if let Some(c) = m.confirm {
        lines.push(Line::from(""));
        lines.push(
            Line::from(match c {
                Confirm::MakePrivate => " Make the relay private (an access code is made if there is none)? y/n",
                Confirm::MakeOpen => " Open the relay to everyone? y/n",
                Confirm::NewCode => " Make a new access code? Users without it cannot open new mailboxes. y/n",
            })
            .yellow()
            .bold(),
        );
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(Block::bordered().title(" Access ")),
        area,
    );
}

fn render_log(f: &mut Frame, m: &Monitor, area: Rect) {
    let block = Block::bordered().title(" Recent warnings and notices (UTC; in memory, the last 200) ");
    let height = block.inner(area).height as usize;
    let end = m.logs.len().saturating_sub(m.scroll);
    let start = end.saturating_sub(height);
    let lines: Vec<Line> = if m.logs.is_empty() {
        vec![Line::from(" nothing yet").dim()]
    } else {
        m.logs[start..end]
            .iter()
            .map(|l| {
                let color = match l.level.as_str() {
                    "ERROR" => Color::Red,
                    "WARN" => Color::Yellow,
                    _ => Color::Gray,
                };
                let t = l.at_unix;
                Line::from(vec![
                    format!(" {:02}:{:02}:{:02} ", t / 3600 % 24, t / 60 % 60, t % 60).dim(),
                    Span::styled(format!("{:<5} ", l.level), Style::default().fg(color)),
                    l.text.clone().into(),
                ])
            })
            .collect()
    };
    f.render_widget(Paragraph::new(lines).block(block), area);
}

// ------------------------------------------------------------ the loop

pub async fn run(state_dir: &Path) -> anyhow::Result<()> {
    let mut term = ratatui::init();
    let r = run_loop(&mut term, state_dir).await;
    ratatui::restore();
    r
}

/// OSC 52: asks the terminal to put `text` on the clipboard (works over SSH).
fn copy(text: &str) {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(text);
    let mut out = std::io::stdout();
    let _ = write!(out, "\x1b]52;c;{b64}\x07");
    let _ = out.flush();
}

async fn refresh_slow(m: &mut Monitor, state_dir: &Path) {
    if let Ok(h) = admin::history(state_dir).await {
        m.set_history(h);
    }
    if let Ok(l) = admin::logs(state_dir).await {
        m.set_logs(l);
    }
    m.read_file();
}

async fn run_loop(term: &mut ratatui::DefaultTerminal, state_dir: &Path) -> anyhow::Result<()> {
    let mut m = Monitor::default();
    let mut next = Instant::now();
    let mut slow = Instant::now();
    loop {
        if Instant::now() >= next {
            m.record(Instant::now(), admin::status(state_dir).await);
            next = Instant::now() + EVERY;
        }
        if Instant::now() >= slow && m.status().is_some() {
            refresh_slow(&mut m, state_dir).await;
            slow = Instant::now() + SLOW_EVERY;
        }
        term.draw(|f| render(f, &m))?;
        let wait = next.saturating_duration_since(Instant::now());
        let ev = tokio::task::block_in_place(|| -> std::io::Result<Option<Event>> {
            if event::poll(wait)? {
                event::read().map(Some)
            } else {
                Ok(None)
            }
        })?;
        let Some(Event::Key(k)) = ev else { continue };
        if k.kind != KeyEventKind::Press {
            continue;
        }
        let Some(action) = m.key(k) else { continue };
        match action {
            Action::Quit => return Ok(()),
            Action::Refresh => refresh_slow(&mut m, state_dir).await,
            Action::Copy(text) => {
                copy(&text);
                m.say("copied (if your terminal allows it)", false);
            }
            Action::SelfTest => {
                let said = match admin::self_test(state_dir).await {
                    Ok(s) if s == "started" => ("self-test started: it goes out through Tor and back".into(), false),
                    Ok(s) if s == "running" => ("a self-test is already running".into(), false),
                    Ok(_) => ("no self-test without a transport".into(), true),
                    Err(e) => (format!("{e:#}"), true),
                };
                m.say(said.0, said.1);
            }
            Action::Reload => reload(&mut m, state_dir, None).await,
            a @ (Action::Save(..) | Action::SetAccess(_) | Action::NewCode) => match m.apply_to_file(&a) {
                Ok(said) => reload(&mut m, state_dir, Some(said)).await,
                Err(e) => m.say(format!("{e:#}"), true),
            },
        }
        next = Instant::now();
    }
}

/// Reloads the relay; `done` is what was changed before.
async fn reload(m: &mut Monitor, state_dir: &Path, done: Option<String>) {
    match admin::reload(state_dir).await {
        Ok(s) => {
            let text = match done {
                Some(d) => format!("{d}; reloaded ({s})"),
                None => format!("reloaded: {s}"),
            };
            m.say(text, false);
        }
        Err(e) => m.say(format!("saved, but the reload failed: {e:#}"), true),
    }
    refresh_slow(m, state_dir).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::history::Bucket;
    use crate::probe::SelfTest;
    use crate::status::current;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sealtor_relay::{Limits, new_store};

    fn screen(m: &Monitor) -> String {
        let mut t = Terminal::new(TestBackend::new(110, 34)).unwrap();
        t.draw(|f| render(f, m)).unwrap();
        let buf = t.backend().buffer();
        (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n")
            .collect()
    }

    fn press(m: &mut Monitor, code: KeyCode) -> Option<Action> {
        m.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    async fn status() -> Status {
        let store = new_store(Limits::default());
        Status {
            transport: "tor".into(),
            onion_state: Some("running".into()),
            onion_reachable: Some(true),
            ..current(&store, "x.onion:7100", unix_now() - 7200).await
        }
    }

    #[tokio::test]
    async fn overview_shows_health_warnings_and_rates() {
        let t0 = Instant::now();
        let mut m = Monitor::default();
        let s = status().await;
        m.record(t0, Ok(s.clone()));
        let later = Status {
            mailboxes: 2048,
            deposits: s.deposits + 30,
            fetches: s.fetches + 60,
            refused_relay_full: 3,
            swap: Some(true),
            self_test: Some(SelfTest {
                at_unix: unix_now(),
                ok: true,
                secs: 4.2,
                error: None,
            }),
            ..s.clone()
        };
        m.record(t0 + Duration::from_secs(30), Ok(later));
        let text = screen(&m);
        assert!(text.contains("● running") && text.contains("up 2h 0m"), "{text}");
        assert!(text.contains("✓ running"), "onion: {text}");
        assert!(text.contains("reached it from outside in 4.2 s"), "{text}");
        assert!(text.contains("2048 / 4096"), "{text}");
        assert!(text.contains("swap is on for the"), "{text}");
        assert!(text.contains("raise max_total_mib"), "{text}");
        assert!(
            text.contains("per minute: 60 deposits, 120 fetches, 6 refused"),
            "{text}"
        );

        // A broken onion service and a failed self-test are problems.
        let broken = Status {
            onion_state: Some("broken".into()),
            onion_reachable: Some(false),
            self_test: Some(SelfTest {
                at_unix: unix_now(),
                ok: false,
                secs: 120.0,
                error: Some("no answer within 120 s".into()),
            }),
            ..s.clone()
        };
        m.record(t0 + Duration::from_secs(31), Ok(broken));
        let text = screen(&m);
        assert!(text.contains("✗ onion service broken"), "{text}");
        assert!(text.contains("self-test failed: no answer"), "{text}");

        m.record(
            t0 + Duration::from_secs(32),
            Err(anyhow::anyhow!("cannot reach the relay")),
        );
        let text = screen(&m);
        assert!(
            text.contains("NOT REACHABLE") && text.contains("cannot reach the relay"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn tabs_traffic_and_log() {
        let mut m = Monitor::default();
        m.record(Instant::now(), Ok(status().await));
        let now = unix_now() / 300 * 300;
        m.set_history(
            (0..20)
                .map(|i| Bucket {
                    end_unix: now - (19 - i) * 300,
                    deposits: i * 10,
                    fetches: 5,
                    refused_access: 1,
                    peak_connections: 3,
                    ..Bucket::default()
                })
                .collect(),
        );
        assert_eq!(press(&mut m, KeyCode::Char('2')), Some(Action::Refresh));
        assert_eq!(m.tab, Tab::Traffic);
        let text = screen(&m);
        assert!(text.contains("the last hour"), "{text}");
        // 13 steps: 70..190.
        assert!(text.contains("Deposits: 1690 in all, up to 190 per step"), "{text}");
        press(&mut m, KeyCode::Char('h'));
        assert!(screen(&m).contains("Deposits: 1900 in all"), "a day");

        m.set_logs(
            (0..50)
                .map(|i| LogLine {
                    at_unix: 3600 + i,
                    level: if i == 49 { "ERROR".into() } else { "INFO".into() },
                    text: format!("line {i}"),
                })
                .collect(),
        );
        press(&mut m, KeyCode::Char('5'));
        let text = screen(&m);
        assert!(text.contains("ERROR line 49"), "{text}");
        press(&mut m, KeyCode::PageUp);
        assert!(!screen(&m).contains("line 49"), "scrolled up");
        press(&mut m, KeyCode::End);
        assert!(screen(&m).contains("line 49"));
        assert_eq!(press(&mut m, KeyCode::Tab), None, "the overview needs nothing more");
        assert_eq!(m.tab, Tab::Overview);
        assert_eq!(press(&mut m, KeyCode::BackTab), Some(Action::Refresh));
        assert_eq!(m.tab, Tab::Log);
        assert_eq!(press(&mut m, KeyCode::Char('q')), Some(Action::Quit));
    }

    #[tokio::test]
    async fn settings_and_access_change_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.toml");
        std::fs::write(&path, "# mine\nmax_total_mib = 256\n").unwrap();
        let mut m = Monitor::default();
        let s = Status {
            config_file: Some(path.display().to_string()),
            ..status().await
        };
        m.record(Instant::now(), Ok(s.clone()));
        m.read_file();
        press(&mut m, KeyCode::Char('3'));
        let text = screen(&m);
        assert!(text.contains("Memory for mail") && text.contains("256 MiB"), "{text}");
        assert!(text.contains("room for 4096 mailboxes"), "{text}");

        // Change it: Enter, digits, Enter.
        assert_eq!(press(&mut m, KeyCode::Enter), None);
        for c in "512".chars() {
            press(&mut m, KeyCode::Char(c));
        }
        assert!(screen(&m).contains("New value for Memory for mail (16–65536 MiB): 512"));
        let a = press(&mut m, KeyCode::Enter).unwrap();
        assert_eq!(a, Action::Save(Field::MaxTotalMib, 512));
        assert_eq!(m.apply_to_file(&a).unwrap(), "Memory for mail set to 512 MiB");
        let text = screen(&m);
        assert!(text.contains("512 MiB"), "{text}");
        assert!(text.contains("the file differs from the running relay"), "{text}");
        assert!(std::fs::read_to_string(&path).unwrap().starts_with("# mine"));
        // Out of range: refused, and said why.
        press(&mut m, KeyCode::Enter);
        press(&mut m, KeyCode::Char('1'));
        let a = press(&mut m, KeyCode::Enter).unwrap();
        assert!(
            m.apply_to_file(&a)
                .unwrap_err()
                .to_string()
                .contains("between 16 and 65536")
        );

        // Access: private with a code, asked first.
        press(&mut m, KeyCode::Char('4'));
        assert_eq!(press(&mut m, KeyCode::Char('p')), None);
        assert!(screen(&m).contains("Make the relay private"));
        assert_eq!(press(&mut m, KeyCode::Char('x')), None, "anything but y says no");
        press(&mut m, KeyCode::Char('p'));
        let a = press(&mut m, KeyCode::Char('y')).unwrap();
        assert_eq!(a, Action::SetAccess(true));
        m.apply_to_file(&a).unwrap();
        let code = m.code.unwrap();
        let text = screen(&m);
        assert!(text.contains("(v shows it)") && !text.contains(&sealtor_proto::access_code_text(&code)));
        press(&mut m, KeyCode::Char('v'));
        assert!(screen(&m).contains(&sealtor_proto::access_code_text(&code)));
        assert_eq!(
            press(&mut m, KeyCode::Char('c')),
            Some(Action::Copy(sealtor_proto::access_code_text(&code)))
        );
        press(&mut m, KeyCode::Char('n'));
        let a = press(&mut m, KeyCode::Char('y')).unwrap();
        m.apply_to_file(&a).unwrap();
        assert_ne!(m.code, Some(code), "a new code");

        // Without a config file nothing can be changed.
        let mut bare = Monitor::default();
        bare.record(Instant::now(), Ok(status().await));
        press(&mut bare, KeyCode::Char('3'));
        assert_eq!(press(&mut bare, KeyCode::Enter), None);
        assert!(screen(&bare).contains("runs without a config file"));
    }
}
