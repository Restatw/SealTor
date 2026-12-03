//! Conversation sequence numbers and recovery (PROTOCOL.md §8).
//!
//! Every pair of devices numbers the text, file and file-chunk messages one
//! sends the other (1, 2, …); the number travels in `Payload.counter` with
//! bit 63 set. The receiver keeps what arrived and reports it in a
//! `SeqState`; the sender keeps every copy until it is confirmed, sends
//! again what was reported missing (through relays only), and deposits again
//! what stays unconfirmed, so a relay's lifetime or restart loses nothing.

use crate::e2ee::queue_control;
use crate::payload::{Content, SeqState};
use crate::{CoreError, Event, Inner, short_hex};
use rand_core::RngCore;
use sealtor_proto::{AccountId, DeviceId};
use sealtor_storage::{MessageKind, SeqPeer, Store};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

type Result<T> = std::result::Result<T, CoreError>;

/// Set in `Payload.counter` on a sequenced message; the rest is the seq.
pub(crate) const SEQ_BIT: u64 = 1 << 63;
/// Most ranges in one `SeqState` list.
pub(crate) const MAX_RANGES: usize = 32;
/// Most copies queued again for one `SeqState`.
const MAX_RESEND: usize = 500;

const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;

/// How long the timers of §8.4 are. Tests shrink them (see
/// [`crate::Core::test_fast_sequence`]).
struct Timing {
    /// A gap must last this long before it is reported.
    settle: u64,
    /// Then a random delay in this range.
    gap: (u64, u64),
    /// A standalone confirmation waits a random delay in this range.
    confirm: (u64, u64),
    /// After reporting a gap, the same gap is not reported again for this long.
    gap_repeat: u64,
    /// One "day" of the redeposit and keep settings.
    day: u64,
}

fn timing(inner: &Inner) -> Timing {
    if inner.seq_test.load(Ordering::Relaxed) {
        Timing {
            settle: 0,
            gap: (0, 200),
            confirm: (0, 200),
            gap_repeat: 2_000,
            day: 1_000,
        }
    } else {
        Timing {
            settle: 2 * MINUTE,
            gap: (MINUTE / 2, 5 * MINUTE),
            confirm: (10 * MINUTE, 30 * MINUTE),
            gap_repeat: 60 * MINUTE,
            day: DAY,
        }
    }
}

fn random_in((lo, hi): (u64, u64)) -> u64 {
    if hi <= lo {
        return lo;
    }
    lo + rand_core::OsRng.next_u64() % (hi - lo)
}

/// The user's settings for §8.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliverySettings {
    /// Send confirmations on their own when nothing else goes to the sender.
    /// Off: only along with other messages (gaps are reported either way).
    pub confirmations: bool,
    /// Deposit an unconfirmed copy again after this many days.
    pub redeposit_days: u32,
    /// Stop after this many days.
    pub keep_days: u32,
}

impl Default for DeliverySettings {
    fn default() -> Self {
        Self {
            confirmations: true,
            redeposit_days: 3,
            keep_days: 30,
        }
    }
}

/// One setting, as `Core::set_delivery` takes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliverySetting {
    Confirmations(bool),
    /// 1–6 days: below a relay's default lifetime of 7 days.
    RedepositDays(u32),
    /// 7–90 days.
    KeepDays(u32),
}

pub const REDEPOSIT_DAYS: std::ops::RangeInclusive<u32> = 1..=6;
pub const KEEP_DAYS: std::ops::RangeInclusive<u32> = 7..=90;

pub(crate) fn settings(s: &Store) -> Result<DeliverySettings> {
    let d = DeliverySettings::default();
    let get = |name: &str, default: i64| -> Result<i64> { Ok(s.seq_setting(name)?.unwrap_or(default)) };
    Ok(DeliverySettings {
        confirmations: get("confirmations", d.confirmations as i64)? != 0,
        redeposit_days: (get("redeposit_days", d.redeposit_days as i64)? as u32).clamp(1, 6),
        keep_days: (get("keep_days", d.keep_days as i64)? as u32).clamp(7, 90),
    })
}

pub(crate) fn set_setting(s: &Store, setting: DeliverySetting) -> Result<()> {
    match setting {
        DeliverySetting::Confirmations(on) => s.set_seq_setting("confirmations", on as i64)?,
        DeliverySetting::RedepositDays(d) if REDEPOSIT_DAYS.contains(&d) => {
            s.set_seq_setting("redeposit_days", d as i64)?
        }
        DeliverySetting::KeepDays(d) if KEEP_DAYS.contains(&d) => s.set_seq_setting("keep_days", d as i64)?,
        _ => return Err(CoreError::BadDeliverySetting),
    }
    Ok(())
}

// ---------------------------------------------------------------- ranges

/// Inclusive ranges, ascending, neither overlapping nor touching.
pub(crate) type Ranges = Vec<(u64, u64)>;

pub(crate) fn parse(text: &str) -> Ranges {
    let mut out = Ranges::new();
    for part in text.split(',').filter(|p| !p.is_empty()) {
        if let Some((a, b)) = part.split_once('-')
            && let (Ok(a), Ok(b)) = (a.parse(), b.parse())
            && a <= b
        {
            insert(&mut out, a, b);
        }
    }
    out
}

pub(crate) fn format(r: &Ranges) -> String {
    r.iter().map(|(a, b)| format!("{a}-{b}")).collect::<Vec<_>>().join(",")
}

/// Adds `[a, b]`, merging with whatever it overlaps or touches.
pub(crate) fn insert(r: &mut Ranges, a: u64, b: u64) {
    let (mut a, mut b) = (a, b);
    let mut out = Ranges::with_capacity(r.len() + 1);
    let mut placed = false;
    for &(x, y) in r.iter() {
        if y.saturating_add(1) < a {
            out.push((x, y));
        } else if b.saturating_add(1) < x {
            if !placed {
                out.push((a, b));
                placed = true;
            }
            out.push((x, y));
        } else {
            a = a.min(x);
            b = b.max(y);
        }
    }
    if !placed {
        out.push((a, b));
    }
    out.sort_unstable();
    *r = out;
}

pub(crate) fn contains(r: &Ranges, x: u64) -> bool {
    r.iter().any(|&(a, b)| a <= x && x <= b)
}

/// Every number in `(from, to]` that is in no range of `r`.
pub(crate) fn gaps(r: &Ranges, from: u64, to: u64) -> Ranges {
    let mut out = Ranges::new();
    let mut next = from + 1;
    for &(a, b) in r {
        if b < next {
            continue;
        }
        if a > to {
            break;
        }
        if a > next {
            out.push((next, (a - 1).min(to)));
        }
        next = next.max(b.saturating_add(1));
    }
    if next <= to {
        out.push((next, to));
    }
    out
}

/// Well formed: at most [`MAX_RANGES`], each non-empty, ascending, apart.
pub(crate) fn valid(r: &[(u64, u64)]) -> bool {
    r.len() <= MAX_RANGES
        && r.iter().all(|&(a, b)| 1 <= a && a <= b)
        && r.windows(2).all(|w| w[0].1.saturating_add(1) < w[1].0)
}

/// The checks of §8.3.
pub(crate) fn valid_state(st: &SeqState) -> bool {
    valid(&st.missing)
        && valid(&st.gone)
        && st.seen >= st.received
        && st.missing.first().is_none_or(|&(a, _)| a > st.received)
        && st.gone.last().is_none_or(|&(_, b)| b <= st.sent)
}

// ---------------------------------------------------------------- receiver

fn seen(received: u64, above: &Ranges) -> u64 {
    above.last().map_or(received, |&(_, b)| b.max(received))
}

/// Moves `received` up over whatever arrived right after it.
fn advance(received: &mut u64, above: &mut Ranges) {
    while let Some(&(a, b)) = above.first() {
        if a > *received + 1 {
            break;
        }
        *received = (*received).max(b);
        above.remove(0);
    }
}

fn missing_of(p: &SeqPeer, above: &Ranges) -> Ranges {
    let top = seen(p.received, above).max(p.head);
    gaps(above, p.received, top)
}

/// When the next `SeqState` to this device is due (§8.4).
fn schedule(t: &Timing, settings: &DeliverySettings, p: &mut SeqPeer, now: u64) {
    let above = parse(&p.above);
    let earliest = |p: &mut SeqPeer, due: u64| {
        p.report_due_ms = Some(p.report_due_ms.map_or(due, |d| d.min(due)));
    };
    if missing_of(p, &above).is_empty() {
        p.gap_since_ms = None;
    } else {
        let since = *p.gap_since_ms.get_or_insert(now);
        earliest(p, since.max(now) + t.settle + random_in(t.gap));
    }
    if !p.gone.is_empty() {
        earliest(p, now + random_in(t.gap));
    }
    if p.dirty && settings.confirmations && p.report_due_ms.is_none() {
        p.report_due_ms = Some(now + random_in(t.confirm));
    }
}

/// A sequenced message with number `seq` arrived from `device`.
pub(crate) fn on_received(s: &mut Store, inner: &Inner, device: &DeviceId, seq: u64, now: u64) -> Result<()> {
    if seq == 0 {
        return Ok(());
    }
    let mut p = s.seq_peer(device)?;
    let mut above = parse(&p.above);
    if seq <= p.received || contains(&above, seq) {
        return Ok(());
    }
    insert(&mut above, seq, seq);
    advance(&mut p.received, &mut above);
    p.above = format(&above);
    p.dirty = true;
    schedule(&timing(inner), &settings(s)?, &mut p, now);
    s.set_seq_peer(device, &p)?;
    Ok(())
}

/// The `SeqState` for `device`, and what is reported is marked so.
fn report(s: &mut Store, inner: &Inner, device: &DeviceId, now: u64) -> Result<SeqState> {
    let t = timing(inner);
    let mut p = s.seq_peer(device)?;
    let above = parse(&p.above);
    let mut missing = missing_of(&p, &above);
    missing.truncate(MAX_RANGES);
    let mut gone = parse(&p.gone);
    let rest = gone.split_off(gone.len().min(MAX_RANGES));
    let st = SeqState {
        received: p.received,
        seen: seen(p.received, &above),
        missing: missing.clone(),
        sent: s.seq_next(device)?.saturating_sub(1),
        gone,
    };
    p.dirty = false;
    p.report_due_ms = None;
    p.gone = format(&rest);
    if !missing.is_empty() {
        // The same gap again only after a while: the sender may be offline.
        p.gap_since_ms = Some(now + t.gap_repeat);
    }
    schedule(&t, &settings(s)?, &mut p, now);
    s.set_seq_peer(device, &p)?;
    Ok(st)
}

// ---------------------------------------------------------------- sender

/// A `SeqState` from `device` (of `account`).
pub(crate) fn on_state(
    s: &mut Store,
    inner: &Inner,
    device: &DeviceId,
    account: &AccountId,
    st: &SeqState,
    now: u64,
    events: &mut Vec<Event>,
) -> Result<()> {
    s.set_seq_capable(device)?;
    let head = s.seq_next(device)?.saturating_sub(1);

    // What it confirms.
    let sent = s.seq_sent(device)?;
    let mut waiting = BTreeSet::new();
    for row in &sent {
        let confirmed = row.seq <= st.received || (row.seq <= st.seen && !contains(&st.missing, row.seq));
        if confirmed {
            if let Some(id) = s.seq_confirm(device, row.seq)?
                && s.message(&id)?
                    .is_some_and(|m| matches!(m.kind, MessageKind::Text | MessageKind::File))
            {
                events.push(Event::MessageDelivered {
                    message_id: id,
                    device: short_hex(device),
                });
            }
        } else {
            waiting.insert(row.seq);
        }
    }

    // What it misses: sent again if we still have it, else reported gone.
    let mut p = s.seq_peer(device)?;
    let mut gone = parse(&p.gone);
    let mut resent = 0;
    for &(a, b) in &st.missing {
        let b = b.min(head);
        if a > b {
            continue;
        }
        let have: Vec<u64> = waiting.range(a..=b).copied().collect();
        let mut held = Ranges::new();
        for &q in &have {
            insert(&mut held, q, q);
            if resent < MAX_RESEND && s.seq_requeue(device, q, now)? {
                resent += 1;
            }
        }
        for (x, y) in gaps(&held, a - 1, b) {
            insert(&mut gone, x, y);
        }
    }
    p.gone = format(&gone);

    // What it tells us as a sender: how far it went, and what it lost for good.
    p.head = p.head.max(st.sent);
    let mut above = parse(&p.above);
    let mut lost = 0u64;
    for &(a, b) in &st.gone {
        let a = a.max(p.received + 1);
        if a > b {
            continue;
        }
        for (x, y) in gaps(&above, a - 1, b) {
            lost += y - x + 1;
        }
        insert(&mut above, a, b);
    }
    advance(&mut p.received, &mut above);
    p.above = format(&above);
    if lost > 0 {
        let from = s.contact_by_account(account)?.map(|c| c.name).unwrap_or_default();
        events.push(Event::MessagesLost { from, count: lost });
    }

    // It has not seen all we sent: tell it how far we went, so it can ask.
    let t = timing(inner);
    if st.seen < head {
        p.dirty = true;
        let due = now + random_in(t.gap);
        p.report_due_ms = Some(p.report_due_ms.map_or(due, |d| d.min(due)));
    }
    schedule(&t, &settings(s)?, &mut p, now);
    s.set_seq_peer(device, &p)?;
    Ok(())
}

// ---------------------------------------------------------------- timers

/// Redeposits what stayed unconfirmed, and queues the `SeqState`s that are
/// due (or can go along with other messages now). Runs before each outbox round.
pub(crate) fn run(s: &mut Store, inner: &Inner, now: u64) -> Result<()> {
    let t = timing(inner);
    let set = settings(s)?;
    let due = s.seq_redeposits_due(now, set.redeposit_days as u64 * t.day, set.keep_days as u64 * t.day)?;
    for (device, seq) in due {
        s.seq_requeue(&device, seq, now)?;
    }
    for device in s.seq_reports_due(now)? {
        let Some((account, _)) = s.contact_device(&device)? else {
            continue;
        };
        let st = report(s, inner, &device, now)?;
        queue_control(s, inner, &account, &[device], &Content::SeqState(st), now)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        let mut r = Ranges::new();
        insert(&mut r, 5, 5);
        insert(&mut r, 1, 2);
        insert(&mut r, 3, 3);
        assert_eq!(r, vec![(1, 3), (5, 5)]);
        insert(&mut r, 4, 4);
        assert_eq!(r, vec![(1, 5)]);
        insert(&mut r, 9, 12);
        assert_eq!(format(&r), "1-5,9-12");
        assert_eq!(parse("1-5,9-12"), r);
        assert_eq!(parse("junk,3-1,,7-8"), vec![(7, 8)]);
        assert!(contains(&r, 10) && !contains(&r, 7));
        assert_eq!(gaps(&r, 0, 14), vec![(6, 8), (13, 14)]);
        assert_eq!(gaps(&r, 5, 8), vec![(6, 8)]);
        assert_eq!(gaps(&Ranges::new(), 2, 4), vec![(3, 4)]);
        assert!(gaps(&r, 9, 12).is_empty());
    }

    #[test]
    fn receiver_state() {
        let mut p = SeqPeer::default();
        let mut above = Ranges::new();
        for q in [1, 2, 4, 5] {
            insert(&mut above, q, q);
            advance(&mut p.received, &mut above);
        }
        assert_eq!((p.received, above.clone()), (2, vec![(4, 5)]));
        assert_eq!(missing_of(&p, &above), vec![(3, 3)]);
        p.head = 8;
        assert_eq!(missing_of(&p, &above), vec![(3, 3), (6, 8)]);
        insert(&mut above, 3, 3);
        advance(&mut p.received, &mut above);
        assert_eq!(p.received, 5);
    }

    #[test]
    fn state_checks() {
        let ok = SeqState {
            received: 2,
            seen: 9,
            missing: vec![(3, 3), (6, 8)],
            sent: 4,
            gone: vec![(1, 4)],
        };
        assert!(valid_state(&ok));
        let bad = [
            SeqState { seen: 1, ..ok.clone() },
            SeqState {
                missing: vec![(2, 3)],
                ..ok.clone()
            },
            SeqState {
                missing: vec![(6, 8), (3, 3)],
                ..ok.clone()
            },
            SeqState {
                missing: vec![(3, 4), (5, 6)],
                ..ok.clone()
            },
            SeqState {
                gone: vec![(1, 5)],
                ..ok.clone()
            },
            SeqState {
                gone: vec![(0, 1)],
                ..ok.clone()
            },
            SeqState {
                gone: (1..=33).map(|i| (i * 3, i * 3)).collect(),
                sent: 1000,
                ..ok.clone()
            },
        ];
        for b in bad {
            assert!(!valid_state(&b), "{b:?}");
        }
    }
}
