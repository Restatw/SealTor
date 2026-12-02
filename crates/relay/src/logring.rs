//! The relay's recent log, kept in memory for the monitor: warnings and
//! errors from everywhere, and the relay's own notices (config reloads, the
//! address). Relay logs never carry mailbox ids, and Arti redacts addresses.

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use tracing::field::{Field, Visit};
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// Lines kept.
pub const KEEP: usize = 200;
/// Longest line kept.
const MAX_LINE: usize = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogLine {
    pub at_unix: u64,
    /// `ERROR`, `WARN` or `INFO`.
    pub level: String,
    pub text: String,
}

#[derive(Clone, Default)]
pub struct LogRing(Arc<Mutex<VecDeque<LogLine>>>);

impl LogRing {
    pub fn lines(&self) -> Vec<LogLine> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    fn push(&self, line: LogLine) {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(line);
        while q.len() > KEEP {
            q.pop_front();
        }
    }
}

/// Collects an event's message and fields into one line.
#[derive(Default)]
struct Text {
    message: String,
    fields: String,
}

impl Visit for Text {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.message, "{value:?}");
        } else {
            let _ = write!(self.fields, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message.push_str(value);
        } else {
            let _ = write!(self.fields, " {}={value}", field.name());
        }
    }
}

/// Whether an event goes to the ring.
fn kept(level: &Level, target: &str, message: &str) -> bool {
    match *level {
        Level::ERROR | Level::WARN => true,
        // The relay's own notices, without the once-a-minute numbers.
        Level::INFO => target.starts_with("sealtor") && message != "relay stats",
        _ => false,
    }
}

impl<S: Subscriber> Layer<S> for LogRing {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if !matches!(*meta.level(), Level::ERROR | Level::WARN | Level::INFO) {
            return;
        }
        let mut t = Text::default();
        event.record(&mut t);
        if !kept(meta.level(), meta.target(), &t.message) {
            return;
        }
        let mut text: String = format!("{}{}", t.message, t.fields)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .take(MAX_LINE)
            .collect();
        text.truncate(text.trim_end().len());
        self.push(LogLine {
            at_unix: crate::status::unix_now(),
            level: meta.level().to_string(),
            text,
        });
    }
}

/// One line each: `unix LEVEL text`.
pub fn encode(lines: &[LogLine]) -> String {
    lines
        .iter()
        .map(|l| format!("{} {} {}\n", l.at_unix, l.level, l.text))
        .collect()
}

pub fn decode(text: &str) -> Vec<LogLine> {
    text.lines()
        .filter_map(|l| {
            let mut it = l.splitn(3, ' ');
            Some(LogLine {
                at_unix: it.next()?.parse().ok()?,
                level: it.next()?.to_owned(),
                text: it.next().unwrap_or("").to_owned(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::prelude::*;

    #[test]
    fn keeps_warnings_and_own_notices() {
        let ring = LogRing::default();
        let sub = tracing_subscriber::registry().with(ring.clone());
        tracing::subscriber::with_default(sub, || {
            tracing::warn!(target: "tor_proto", "circuit\nfailed");
            tracing::info!(target: "tor_dirmgr", "noise");
            tracing::info!(target: "sealtor_relay", boxes = 3, "relay stats");
            tracing::info!(target: "sealtor_relay", "config reloaded: no changes");
            tracing::debug!(target: "sealtor_relay", "hidden");
            for i in 0..KEEP {
                tracing::error!(target: "x", "e{i}");
            }
        });
        let lines = ring.lines();
        assert_eq!(lines.len(), KEEP);
        assert_eq!(lines.last().unwrap().text, format!("e{}", KEEP - 1));
        let ring2 = LogRing::default();
        let sub = tracing_subscriber::registry().with(ring2.clone());
        tracing::subscriber::with_default(sub, || {
            tracing::warn!(target: "tor_proto", "circuit\nfailed");
            tracing::info!(target: "tor_dirmgr", "noise");
            tracing::info!(target: "sealtor_relay", boxes = 3, "relay stats");
            tracing::info!(target: "sealtor_relay", n = 2, "config reloaded");
        });
        let got: Vec<(String, String)> = ring2.lines().into_iter().map(|l| (l.level, l.text)).collect();
        assert_eq!(
            got,
            [
                ("WARN".to_string(), "circuit failed".to_string()),
                ("INFO".into(), "config reloaded n=2".into())
            ]
        );
        let back = decode(&encode(&ring2.lines()));
        assert_eq!(back, ring2.lines());
    }
}
