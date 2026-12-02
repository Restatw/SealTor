//! Traffic history for the monitor: aggregate numbers in five-minute
//! buckets, the last 24 hours, kept in memory only. Never a mailbox id, and
//! nothing finer than five minutes once a bucket is closed.

use crate::status::Status;
use std::collections::VecDeque;

/// Length of a bucket.
pub const BUCKET_SECS: u64 = 300;
/// Buckets kept: 24 hours.
pub const BUCKETS: usize = 288;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bucket {
    /// When the bucket ends (start + [`BUCKET_SECS`]).
    pub end_unix: u64,
    pub deposits: u64,
    pub fetches: u64,
    /// Refused deposits and fetches of every kind (access refusals apart).
    pub refused: u64,
    /// Wrong or missing access codes.
    pub refused_access: u64,
    /// Most connections seen at once.
    pub peak_connections: usize,
    /// Most bytes stored at once.
    pub peak_bytes: usize,
    /// Mailboxes at the last sample.
    pub mailboxes: usize,
}

/// The running totals a bucket counts the growth of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Totals {
    started: u64,
    deposits: u64,
    fetches: u64,
    refused: u64,
    refused_access: u64,
}

impl Totals {
    fn of(s: &Status) -> Self {
        Self {
            started: s.started_unix,
            deposits: s.deposits,
            fetches: s.fetches,
            refused: s.refused(),
            refused_access: s.refused_access,
        }
    }
}

#[derive(Debug, Default)]
pub struct History {
    closed: VecDeque<Bucket>,
    current: Bucket,
    last: Option<Totals>,
}

impl History {
    /// Adds a reading taken at `now`.
    pub fn sample(&mut self, s: &Status, now: u64) {
        let end = (now / BUCKET_SECS + 1) * BUCKET_SECS;
        if self.current.end_unix == 0 {
            self.current.end_unix = end;
        } else if end > self.current.end_unix {
            self.closed.push_back(self.current);
            while self.closed.len() > BUCKETS {
                self.closed.pop_front();
            }
            self.current = Bucket {
                end_unix: end,
                ..Bucket::default()
            };
        }
        let t = Totals::of(s);
        // The first reading, or a restarted relay, only sets the baseline.
        if let Some(last) = self.last.filter(|l| l.started == t.started) {
            let c = &mut self.current;
            c.deposits += t.deposits.saturating_sub(last.deposits);
            c.fetches += t.fetches.saturating_sub(last.fetches);
            c.refused += t.refused.saturating_sub(last.refused);
            c.refused_access += t.refused_access.saturating_sub(last.refused_access);
        }
        self.last = Some(t);
        let c = &mut self.current;
        c.peak_connections = c.peak_connections.max(s.connections);
        c.peak_bytes = c.peak_bytes.max(s.bytes);
        c.mailboxes = s.mailboxes;
    }

    /// Closed buckets, oldest first, then the one still filling.
    pub fn buckets(&self) -> Vec<Bucket> {
        let mut v: Vec<Bucket> = self.closed.iter().copied().collect();
        if self.current.end_unix != 0 {
            v.push(self.current);
        }
        v
    }
}

/// One bucket per line: `end deposits fetches refused refused_access
/// peak_connections peak_bytes mailboxes`.
pub fn encode(buckets: &[Bucket]) -> String {
    buckets
        .iter()
        .map(|b| {
            format!(
                "{} {} {} {} {} {} {} {}\n",
                b.end_unix,
                b.deposits,
                b.fetches,
                b.refused,
                b.refused_access,
                b.peak_connections,
                b.peak_bytes,
                b.mailboxes
            )
        })
        .collect()
}

pub fn decode(text: &str) -> anyhow::Result<Vec<Bucket>> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let n: Vec<u64> = l
                .split_whitespace()
                .map(str::parse)
                .collect::<Result<_, _>>()
                .map_err(|_| anyhow::anyhow!("bad history line"))?;
            let [end_unix, deposits, fetches, refused, refused_access, c, b, m] = n[..] else {
                anyhow::bail!("bad history line");
            };
            Ok(Bucket {
                end_unix,
                deposits,
                fetches,
                refused,
                refused_access,
                peak_connections: c as usize,
                peak_bytes: b as usize,
                mailboxes: m as usize,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::current;
    use sealtor_relay::{Limits, new_store};

    #[tokio::test]
    async fn buckets_count_growth_and_peaks() {
        let store = new_store(Limits::default());
        let base = current(&store, "x", 1000).await;
        let at = |deposits, connections, bytes| Status {
            deposits,
            connections,
            bytes,
            ..base.clone()
        };
        let mut h = History::default();
        let t0 = 3000; // a bucket boundary
        h.sample(&at(100, 1, 10), t0 + 1);
        h.sample(&at(110, 5, 50), t0 + 60);
        h.sample(&at(115, 2, 20), t0 + 290);
        // Next bucket.
        h.sample(&at(120, 1, 5), t0 + 310);
        let b = h.buckets();
        assert_eq!(b.len(), 2);
        assert_eq!(
            (b[0].end_unix, b[0].deposits, b[0].peak_connections, b[0].peak_bytes),
            (t0 + 300, 15, 5, 50),
            "the first reading is only a baseline"
        );
        assert_eq!((b[1].end_unix, b[1].deposits, b[1].peak_connections), (t0 + 600, 5, 1));
        // A restart starts again from its own counters.
        h.sample(
            &Status {
                started_unix: 2,
                deposits: 3,
                ..base.clone()
            },
            t0 + 320,
        );
        assert_eq!(h.buckets()[1].deposits, 5);
        assert_eq!(decode(&encode(&h.buckets())).unwrap(), h.buckets());
        // 24 hours at most.
        for i in 0..400 {
            h.sample(&base, t0 + 600 + i * BUCKET_SECS);
        }
        assert_eq!(h.buckets().len(), BUCKETS + 1);
        assert!(decode("1 2 3").is_err());
    }
}
