//! `sealtor-relay monitor`: a live dashboard of the running relay, read once
//! a second from its admin socket.

use crate::admin;
use crate::status::{Status, size, span};
use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Gauge, Paragraph, Sparkline};
use std::collections::VecDeque;
use std::path::Path;
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(1);
/// Samples kept for rates and the activity graph.
const WINDOW: usize = 120;

#[derive(Default)]
pub struct Monitor {
    /// The latest reading, or why there is none.
    last: Option<Result<Status, String>>,
    history: VecDeque<(Instant, Status)>,
    message: Option<String>,
}

impl Monitor {
    pub fn record(&mut self, at: Instant, r: anyhow::Result<Status>) {
        match r {
            Ok(s) => {
                // A restarted relay starts its counters again.
                if self
                    .history
                    .back()
                    .is_some_and(|(_, p)| p.started_unix != s.started_unix)
                {
                    self.history.clear();
                }
                self.history.push_back((at, s.clone()));
                if self.history.len() > WINDOW {
                    self.history.pop_front();
                }
                self.last = Some(Ok(s));
            }
            Err(e) => self.last = Some(Err(format!("{e:#}"))),
        }
    }

    /// Per minute over the kept samples: (deposits, fetches, refused).
    fn rates(&self) -> Option<(f64, f64, f64)> {
        let ((t0, a), (t1, b)) = (self.history.front()?, self.history.back()?);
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

    /// Deposits plus fetches per sample interval.
    fn activity(&self) -> Vec<u64> {
        self.history
            .iter()
            .zip(self.history.iter().skip(1))
            .map(|((_, a), (_, b))| (b.deposits + b.fetches).saturating_sub(a.deposits + a.fetches))
            .collect()
    }
}

fn ratio(used: usize, max: usize) -> f64 {
    if max == 0 {
        0.0
    } else {
        (used as f64 / max as f64).clamp(0.0, 1.0)
    }
}

fn gauge<'a>(title: &'a str, used: usize, max: usize, label: String) -> Gauge<'a> {
    let r = ratio(used, max);
    let color = if r >= 0.9 {
        Color::Red
    } else if r >= 0.7 {
        Color::Yellow
    } else {
        Color::Green
    };
    Gauge::default()
        .block(Block::bordered().title(title))
        .gauge_style(Style::default().fg(color))
        .ratio(r)
        .label(label)
}

pub fn render(f: &mut Frame, m: &Monitor) {
    let [head, body, foot] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(0), Constraint::Length(1)]).areas(f.area());
    let help = Line::from(vec![
        " r ".reversed(),
        " reload config  ".into(),
        " q ".reversed(),
        " quit  ".into(),
        Span::raw(m.message.clone().unwrap_or_default()).italic(),
    ]);
    f.render_widget(Paragraph::new(help), foot);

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
            f.render_widget(Paragraph::new(text), Rect { height: 3, ..body });
            return;
        }
        Some(Ok(s)) => s,
    };
    let up = span(s.updated_unix.saturating_sub(s.started_unix));
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                format!(" sealtor-relay {} ", s.version).bold(),
                " ● running ".green(),
                format!(" up {up}").into(),
            ]),
            Line::from(format!(" {}", s.address)).style(Style::default().add_modifier(Modifier::DIM)),
        ]),
        head,
    );

    let rows = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(5),
        Constraint::Length(4),
    ])
    .split(body);
    f.render_widget(
        gauge(
            "Mailboxes",
            s.mailboxes,
            s.max_mailboxes,
            format!(
                "{} / {}  (each keeps {} reserved)",
                s.mailboxes,
                s.max_mailboxes,
                size(s.floor)
            ),
        ),
        rows[0],
    );
    f.render_widget(
        gauge(
            "Shared space",
            s.shared_bytes,
            s.shared_budget,
            format!("{} / {}", size(s.shared_bytes), size(s.shared_budget)),
        ),
        rows[1],
    );
    f.render_widget(
        gauge(
            "Stored in total",
            s.bytes,
            s.max_total_bytes,
            format!("{} / {}", size(s.bytes), size(s.max_total_bytes)),
        ),
        rows[2],
    );
    f.render_widget(
        gauge(
            "Connections",
            s.connections,
            s.max_connections,
            format!(
                "{} / {}  ({} dropped at the limit)",
                s.connections, s.max_connections, s.dropped_connections
            ),
        ),
        rows[3],
    );

    let title = match m.rates() {
        Some((d, fe, r)) => format!("Activity — per minute: {d:.0} deposits, {fe:.0} fetches, {r:.0} refused"),
        None => "Activity".into(),
    };
    let data = m.activity();
    f.render_widget(
        Sparkline::default()
            .block(Block::bordered().title(title))
            .data(&data[data.len().saturating_sub(rows[4].width.saturating_sub(2) as usize)..])
            .style(Style::default().fg(Color::Cyan)),
        rows[4],
    );

    let refused = vec![
        Line::from(format!(
            " relay full {}   mailbox full {}   rate limited {}",
            s.refused_relay_full, s.refused_mailbox_full, s.refused_rate_limited
        )),
        Line::from(format!(
            " unknown mailbox {}   too large {}   new mailbox {}",
            s.refused_unknown_mailbox, s.refused_too_large, s.refused_new_mailbox
        )),
    ];
    let full = s.refused_relay_full > 0 || s.refused_new_mailbox > 0;
    let block = Block::bordered().title(format!(
        "Since start: {} deposits, {} fetches — refused{}",
        s.deposits,
        s.fetches,
        if full {
            " (relay full: raise max_total_mib?)"
        } else {
            ""
        }
    ));
    f.render_widget(Paragraph::new(refused).block(block), rows[5]);
}

pub async fn run(state_dir: &Path) -> anyhow::Result<()> {
    let mut term = ratatui::init();
    let r = run_loop(&mut term, state_dir).await;
    ratatui::restore();
    r
}

async fn run_loop(term: &mut ratatui::DefaultTerminal, state_dir: &Path) -> anyhow::Result<()> {
    let mut m = Monitor::default();
    let mut next = Instant::now();
    loop {
        if Instant::now() >= next {
            m.record(Instant::now(), admin::status(state_dir).await);
            next = Instant::now() + EVERY;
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
        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
            KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
            KeyCode::Char('r') => {
                m.message = Some(match admin::reload(state_dir).await {
                    Ok(s) => format!("reloaded: {s}"),
                    Err(e) => format!("reload failed: {e:#}"),
                });
                next = Instant::now();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::{current, unix_now};
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;
    use sealtor_relay::{Limits, new_store};

    fn screen(m: &Monitor) -> String {
        let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
        t.draw(|f| render(f, m)).unwrap();
        let buf = t.backend().buffer();
        (0..buf.area.height)
            .map(|y| (0..buf.area.width).map(|x| buf[(x, y)].symbol()).collect::<String>() + "\n")
            .collect()
    }

    #[tokio::test]
    async fn dashboard_shows_use_and_rates() {
        let store = new_store(Limits::default());
        let t0 = Instant::now();
        let mut m = Monitor::default();
        let s = current(&store, "x.onion:7100", unix_now() - 7200).await;
        m.record(t0, Ok(s.clone()));
        let later = Status {
            mailboxes: 2048,
            deposits: s.deposits + 30,
            fetches: s.fetches + 60,
            refused_relay_full: 3,
            ..s.clone()
        };
        m.record(t0 + Duration::from_secs(30), Ok(later));
        let text = screen(&m);
        assert!(text.contains("● running"), "{text}");
        assert!(text.contains("up 2h 0m"), "{text}");
        assert!(text.contains("2048 / 4096"), "{text}");
        assert!(
            text.contains("per minute: 60 deposits, 120 fetches, 6 refused"),
            "{text}"
        );
        assert!(text.contains("raise max_total_mib"), "{text}");

        m.record(
            t0 + Duration::from_secs(31),
            Err(anyhow::anyhow!("cannot reach the relay")),
        );
        let text = screen(&m);
        assert!(
            text.contains("NOT REACHABLE") && text.contains("cannot reach the relay"),
            "{text}"
        );

        // A restart (new start time) resets the rates.
        m.record(t0 + Duration::from_secs(40), Ok(Status { started_unix: 1, ..s }));
        assert_eq!(m.history.len(), 1);
        assert!(m.rates().is_none());
    }
}
