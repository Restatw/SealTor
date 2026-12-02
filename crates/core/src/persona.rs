//! Personas (docs/GROUPS.md §3): separate accounts that the main account
//! keeps in `<data dir>/personas/<id>/`, each with its own database, keys,
//! mailboxes and network footprint.
//!
//! The main account holds each persona's database key, so unlocking it
//! unlocks them. Opening a persona is an ordinary [`Core::open`]; what makes
//! it behave as a persona is the mark in its own database, so a persona can
//! never be opened as an ordinary account by mistake.
//!
//! **Other devices.** A persona lives on every device of the main account.
//! The device that creates it (its *origin*) tells the others over the main
//! account's own-devices channel (`PersonaAdd`). Each of them makes an empty
//! persona of its own and answers with a link code (`PersonaLinkCode`), which
//! the origin enters into its copy, as if the user had typed it: the existing
//! link flow (PROTOCOL §4.2) then joins the copies into one account. Deleting
//! a persona anywhere deletes it everywhere (`PersonaRemoved`), and a newly
//! linked device asks for the personas it is missing (`PersonaHello`).
//! Opening, linking and closing need the persona's [`Core`], so whoever opens
//! the personas (the api crate's `Profiles`) acts on the events.

use crate::e2ee;
use crate::payload::Content;
use crate::{Core, CoreError, DB_FILE, DbSecret, Event, Inner, Result, now_ms};
use rand_core::RngCore;
use sealtor_proto::{AccountId, DeviceId};
use sealtor_storage::{PersonaRow, Store};
use sealtor_transport::Lane;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

/// Directory under the main data dir that holds the personas.
pub const PERSONAS_DIR: &str = "personas";

/// Device name of every persona device: names would tell people apart.
pub const PERSONA_DEVICE_NAME: &str = "device";

/// Longest persona label (only shown locally).
pub const MAX_LABEL_CHARS: usize = 32;

/// Each copy a persona sends waits a random time up to this before its
/// first attempt, so copies to several people do not leave together.
pub const SEND_JITTER_MS: u64 = 30_000;

/// How long a persona's link code for another of our devices stays valid. It
/// is never shown to anyone (it travels end-to-end encrypted between our own
/// devices), and the devices may be online at different times.
pub const PERSONA_LINK_TTL_MS: u64 = 7 * 24 * 3600 * 1000;

/// Longest link code accepted in a `PersonaLinkCode`.
pub(crate) const MAX_LINK_CODE: usize = 8 * 1024;

/// A persona fetches its mailboxes every 1–3 minutes, on its own schedule.
const FETCH_MIN: Duration = Duration::from_secs(60);
const FETCH_MAX: Duration = Duration::from_secs(180);
/// While its group is on screen: every 10–15 seconds.
const FOCUS_FETCH_MIN: Duration = Duration::from_secs(10);
const FOCUS_FETCH_MAX: Duration = Duration::from_secs(15);
/// How long one [`Core::focus`] lasts; the front end renews it while it shows the group.
pub const FOCUS_MS: u64 = 5 * 60 * 1000;

/// A persona of this account, as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersonaInfo {
    /// Hex; also the name of its directory.
    pub id: String,
    pub label: String,
}

/// What it takes to open a persona with [`Core::open`], and to tell whether
/// this copy still has to be linked.
pub struct PersonaOpen {
    pub info: PersonaInfo,
    pub data_dir: PathBuf,
    pub secret: DbSecret,
    /// The persona's account (hex). A copy whose account differs has not been
    /// linked by the persona's creator yet.
    pub account: String,
    /// Created on this device.
    pub origin: bool,
}

fn random_below(max: u64) -> u64 {
    if max == 0 {
        return 0;
    }
    rand_core::OsRng.next_u64() % max
}

/// The delay before a persona's copy is first sent (see [`SEND_JITTER_MS`]).
pub(crate) fn send_delay() -> u64 {
    random_below(SEND_JITTER_MS + 1)
}

/// How long a persona waits between mailbox fetches: often while it is
/// focused (see [`Core::focus`]), otherwise on its slow schedule.
pub(crate) fn fetch_interval(focused: bool) -> Duration {
    let (min, max) = if focused {
        (FOCUS_FETCH_MIN, FOCUS_FETCH_MAX)
    } else {
        (FETCH_MIN, FETCH_MAX)
    };
    let span = (max - min).as_millis() as u64;
    min + Duration::from_millis(random_below(span + 1))
}

/// Before its first fetch, a persona waits a random part of one interval, so
/// personas started together do not fetch together.
pub(crate) fn first_fetch_delay() -> Duration {
    Duration::from_millis(random_below(FETCH_MIN.as_millis() as u64))
}

/// One circuit per persona and relay for deposits (instead of one per
/// mailbox): a message to many people does not open many circuits, and the
/// deposits share a circuit only with others of the same pseudonym.
pub(crate) fn deposit_lane(account: &[u8; 16], relay: &str) -> Lane {
    Lane::new("persona-deposit", &[account, relay.as_bytes()])
}

/// Time as a persona shows it to others: whole minutes, and an HLC made of
/// that minute and the message counter, so messages still sort in order.
pub(crate) fn coarse_time(sent_at_ms: u64, counter: u64) -> (u64, u64) {
    let minute = sent_at_ms - sent_at_ms % 60_000;
    (minute, (minute << 16) | (counter & 0xffff))
}

fn check_label(label: &str) -> Result<String> {
    let label = label.trim();
    if !valid_label(label) {
        return Err(CoreError::BadLabel);
    }
    Ok(label.to_owned())
}

/// 1–[`MAX_LABEL_CHARS`] characters, no control characters, no surrounding spaces.
pub(crate) fn valid_label(label: &str) -> bool {
    let n = label.chars().count();
    n > 0 && n <= MAX_LABEL_CHARS && label.trim() == label && !label.chars().any(char::is_control)
}

/// `label`, or `label 2`, `label 3`, … if another persona already has it.
fn free_label(s: &Store, label: &str) -> Result<String> {
    let taken: Vec<String> = s.personas()?.into_iter().map(|p| p.label).collect();
    let mut candidate = label.to_owned();
    let mut n = 2;
    while taken.contains(&candidate) {
        let suffix = format!(" {n}");
        let keep = MAX_LABEL_CHARS - suffix.chars().count();
        candidate = label.chars().take(keep).collect::<String>() + &suffix;
        n += 1;
    }
    Ok(candidate)
}

fn dir_of(main_dir: &Path, id: &[u8; 16]) -> PathBuf {
    main_dir.join(PERSONAS_DIR).join(hex::encode(id))
}

fn info_of(row: &PersonaRow) -> PersonaInfo {
    PersonaInfo {
        id: hex::encode(row.persona_id),
        label: row.label.clone(),
    }
}

fn open_info(main_dir: &Path, row: PersonaRow) -> PersonaOpen {
    PersonaOpen {
        info: info_of(&row),
        data_dir: dir_of(main_dir, &row.persona_id),
        account: hex::encode(row.account_id),
        origin: row.origin,
        secret: DbSecret::RawKey(row.db_key),
    }
}

fn parse_id(id: &str) -> Result<[u8; 16]> {
    hex::decode(id)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CoreError::UnknownPersona(id.to_owned()))
}

fn new_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(key.as_mut());
    key
}

// ------------------------------------------------------------ received from our other devices
// Called inside the receiving transaction (e2ee::accept) after the checks.

/// `PersonaAdd`: remember the persona; it is created and opened later.
pub(crate) fn on_add(
    s: &mut Store,
    persona_id: [u8; 16],
    account: AccountId,
    label: &str,
    from: DeviceId,
    now: u64,
    events: &mut Vec<Event>,
) -> Result<()> {
    if s.personas()?.iter().any(|p| p.persona_id == persona_id) {
        return Ok(());
    }
    let label = free_label(s, label)?;
    s.add_persona(&PersonaRow {
        persona_id,
        label: label.clone(),
        db_key: new_key(),
        created_at_ms: now,
        account_id: account,
        origin: false,
        requested_by: Some(from),
        removed: false,
    })?;
    events.push(Event::PersonaAdded {
        id: hex::encode(persona_id),
        label,
    });
    Ok(())
}

/// `PersonaLinkCode`: keep the code for the persona's opener to enter.
pub(crate) fn on_link_code(
    s: &mut Store,
    inner: &Inner,
    persona_id: [u8; 16],
    code: &str,
    events: &mut Vec<Event>,
) -> Result<()> {
    let ours = s
        .personas()?
        .iter()
        .any(|p| p.persona_id == persona_id && p.origin && !p.removed);
    if ours {
        inner
            .persona_codes
            .lock()
            .unwrap()
            .entry(persona_id)
            .or_default()
            .push(code.to_owned());
        events.push(Event::PersonaLinkRequested {
            id: hex::encode(persona_id),
        });
    }
    Ok(())
}

/// `PersonaRemoved`: mark it; it is erased once closed.
pub(crate) fn on_removed(s: &mut Store, persona_id: [u8; 16], events: &mut Vec<Event>) -> Result<()> {
    let Some(row) = s
        .personas()?
        .into_iter()
        .find(|p| p.persona_id == persona_id && !p.removed)
    else {
        return Ok(());
    };
    s.set_persona_removed(&persona_id)?;
    events.push(Event::PersonaRemoved {
        id: hex::encode(persona_id),
        label: row.label,
    });
    Ok(())
}

/// `PersonaHello`: a new device of ours gets every persona created here.
pub(crate) fn on_hello(s: &mut Store, inner: &Inner, from: DeviceId, now: u64) -> Result<()> {
    let me = inner.me().account_id;
    for p in s.personas()?.into_iter().filter(|p| p.origin && !p.removed) {
        let add = Content::PersonaAdd {
            persona_id: p.persona_id,
            account: p.account_id,
            label: p.label,
        };
        e2ee::queue_control(s, inner, &me, &[from], &add, now)?;
    }
    Ok(())
}

impl Core {
    /// Whether this account is a persona.
    pub fn is_persona(&self) -> bool {
        self.inner.persona
    }

    fn main_only(&self) -> Result<()> {
        if self.inner.persona {
            return Err(CoreError::PersonaNotMain);
        }
        Ok(())
    }

    /// This account's personas, oldest first.
    pub async fn personas(&self) -> Result<Vec<PersonaInfo>> {
        self.main_only()?;
        let rows = self.inner.db(|s| s.personas()).await?;
        Ok(rows.iter().filter(|r| !r.removed).map(info_of).collect())
    }

    /// Everything needed to open each persona. A persona added by another
    /// device gets its database here, on first use.
    pub async fn persona_configs(&self) -> Result<Vec<PersonaOpen>> {
        self.main_only()?;
        let dir = self.inner.data_dir.clone();
        let rows: Vec<_> = self
            .inner
            .db(|s| s.personas())
            .await?
            .into_iter()
            .filter(|r| !r.removed)
            .collect();
        let mut out = Vec::new();
        for row in rows {
            let pdir = dir_of(&dir, &row.persona_id);
            if !pdir.join(DB_FILE).exists() {
                let (d, key) = (pdir.clone(), row.db_key.clone());
                tokio::task::spawn_blocking(move || Core::create_persona_db(&d, &key))
                    .await
                    .map_err(|e| CoreError::Internal(e.to_string()))??;
            }
            out.push(open_info(&dir, row));
        }
        Ok(out)
    }

    /// Personas deleted on another device and not erased here yet.
    pub async fn removed_personas(&self) -> Result<Vec<PersonaInfo>> {
        self.main_only()?;
        let rows = self.inner.db(|s| s.personas()).await?;
        Ok(rows.iter().filter(|r| r.removed).map(info_of).collect())
    }

    /// Creates a new persona with a random key and an account of its own, and
    /// asks our other devices to add it too. It is not opened: open it with
    /// [`Core::open`] and the returned config.
    pub async fn create_persona(&self, label: &str) -> Result<PersonaOpen> {
        self.main_only()?;
        let label = check_label(label)?;
        let taken = {
            let l = label.clone();
            self.inner
                .db(move |s| Ok(s.personas()?.iter().any(|p| p.label == l)))
                .await?
        };
        if taken {
            return Err(CoreError::LabelTaken(label));
        }
        let mut id = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut id);
        let key = new_key();
        let dir = dir_of(&self.inner.data_dir, &id);
        let account_id = {
            let (dir, key) = (dir.clone(), key.clone());
            tokio::task::spawn_blocking(move || Core::create_persona_db(&dir, &key))
                .await
                .map_err(|e| CoreError::Internal(e.to_string()))??
        };
        let row = PersonaRow {
            persona_id: id,
            label,
            db_key: key,
            created_at_ms: now_ms(),
            account_id,
            origin: true,
            requested_by: None,
            removed: false,
        };
        let (stored, inner) = (row.clone(), self.inner.clone());
        let saved = self
            .inner
            .db_core(move |s| {
                s.atomic(|s| {
                    s.add_persona(&stored)?;
                    let me = inner.me().account_id;
                    let own = e2ee::own_devices(s)?;
                    let add = Content::PersonaAdd {
                        persona_id: stored.persona_id,
                        account: stored.account_id,
                        label: stored.label.clone(),
                    };
                    e2ee::queue_control(s, &inner, &me, &own, &add, now_ms())
                })
            })
            .await;
        if let Err(e) = saved {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        self.inner.outbox_wake.notify_one();
        Ok(open_info(&self.inner.data_dir, row))
    }

    fn create_persona_db(dir: &Path, key: &Zeroizing<[u8; 32]>) -> Result<[u8; 16]> {
        let secret = DbSecret::RawKey(key.clone());
        Self::create(
            dir,
            &secret,
            PERSONA_DEVICE_NAME,
            Default::default(),
            sealtor_crypto::AccountKey::generate(),
            None,
            true,
        )
    }

    /// Deletes a persona here and asks our other devices to delete it too.
    /// It must be closed (its [`Core`] dropped) first, or this fails with
    /// [`CoreError::Busy`].
    pub async fn delete_persona(&self, id: &str) -> Result<PersonaInfo> {
        self.main_only()?;
        let pid = parse_id(id)?;
        let info = self.erase_persona(pid, id).await?;
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| {
                let me = inner.me().account_id;
                let own = e2ee::own_devices(s)?;
                let removed = Content::PersonaRemoved { persona_id: pid };
                e2ee::queue_control(s, &inner, &me, &own, &removed, now_ms())
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(info)
    }

    /// Erases a persona that was deleted on another device (see
    /// [`Event::PersonaRemoved`]). It must be closed first.
    pub async fn forget_persona(&self, id: &str) -> Result<PersonaInfo> {
        self.main_only()?;
        let pid = parse_id(id)?;
        self.erase_persona(pid, id).await
    }

    async fn erase_persona(&self, pid: [u8; 16], id: &str) -> Result<PersonaInfo> {
        let dir = dir_of(&self.inner.data_dir, &pid);
        let info = self
            .inner
            .db(|s| s.personas())
            .await?
            .iter()
            .find(|p| p.persona_id == pid)
            .map(info_of)
            .ok_or_else(|| CoreError::UnknownPersona(id.to_owned()))?;
        if dir.exists() {
            // Fails while the persona is open.
            drop(crate::lock_data_dir(&dir)?);
        }
        self.inner.db(move |s| s.remove_persona(&pid)).await?;
        if dir.exists() {
            std::fs::remove_dir_all(&dir)?;
        }
        Ok(info)
    }

    /// On a persona added by another device: sends `code` (from
    /// [`Core::persona_link_code`] of the persona) to the device that asked.
    pub async fn send_persona_link_code(&self, id: &str, code: &str) -> Result<()> {
        self.main_only()?;
        let pid = parse_id(id)?;
        let (inner, code) = (self.inner.clone(), code.to_owned());
        let id = id.to_owned();
        self.inner
            .db_core(move |s| {
                let row = s
                    .personas()?
                    .into_iter()
                    .find(|p| p.persona_id == pid && !p.removed)
                    .ok_or(CoreError::UnknownPersona(id))?;
                let Some(to) = row.requested_by else {
                    return Ok(());
                };
                let me = inner.me().account_id;
                let msg = Content::PersonaLinkCode { persona_id: pid, code };
                e2ee::queue_control(s, &inner, &me, &[to], &msg, now_ms())
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(())
    }

    /// Link codes our other devices sent for persona `id` (see
    /// [`Event::PersonaLinkRequested`]); each is returned once.
    pub fn take_persona_link_codes(&self, id: &str) -> Vec<String> {
        let Ok(pid) = parse_id(id) else {
            return Vec::new();
        };
        self.inner
            .persona_codes
            .lock()
            .unwrap()
            .remove(&pid)
            .unwrap_or_default()
    }

    /// The user is looking at this persona (its group is on screen): fetch
    /// every 10–15 seconds for the next [`FOCUS_MS`], starting now. Only a
    /// relay sees the difference, and it cannot tell whose mailbox it is.
    pub fn focus(&self) {
        if self.inner.persona {
            self.inner
                .focus_until
                .store(now_ms() + FOCUS_MS, std::sync::atomic::Ordering::Relaxed);
            self.inner.mailbox_wake.notify_one();
        }
    }

    /// **Tests only.** Sends a persona's copies without the random delay.
    /// Never call this in a front end: the delays are what keep a relay from
    /// grouping copies by time (docs/GROUPS.md §3).
    #[doc(hidden)]
    pub async fn test_without_send_delays(&self) -> Result<()> {
        self.inner
            .db(|s| {
                s.set_send_delay(None);
                Ok(())
            })
            .await
    }

    /// On a persona: a link code for its creator, valid for
    /// [`PERSONA_LINK_TTL_MS`]. Never shown to the user.
    pub async fn persona_link_code(&self) -> Result<String> {
        if !self.inner.persona {
            return Err(CoreError::Internal("not a persona".into()));
        }
        self.link_code_valid_for(PERSONA_LINK_TTL_MS).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coarse_time_keeps_order_within_a_minute() {
        let (t, a) = coarse_time(3 * 60_000 + 59_999, 7);
        let (_, b) = coarse_time(3 * 60_000 + 1, 8);
        assert_eq!(t, 3 * 60_000);
        assert!(b > a, "a later message (higher counter) sorts after");
        let (_, c) = coarse_time(4 * 60_000, 9);
        assert!(c > b);
    }

    #[test]
    fn labels() {
        assert_eq!(check_label("  book club ").unwrap(), "book club");
        assert!(check_label("").is_err());
        assert!(check_label("a\nb").is_err());
        assert!(check_label(&"x".repeat(33)).is_err());
        assert!(!valid_label(" padded"));
    }

    #[test]
    fn delays_stay_in_range() {
        for _ in 0..1000 {
            assert!(send_delay() <= SEND_JITTER_MS);
            let f = fetch_interval(false);
            assert!(f >= FETCH_MIN && f <= FETCH_MAX);
            let f = fetch_interval(true);
            assert!(f >= FOCUS_FETCH_MIN && f <= FOCUS_FETCH_MAX);
            assert!(first_fetch_delay() < FETCH_MIN);
        }
    }

    #[test]
    fn labels_from_other_devices_never_clash() {
        let mut s = Store::open_in_memory(sealtor_storage::DbKey::Raw(&[1; 32])).unwrap();
        let row = |id: u8, label: &str| PersonaRow {
            persona_id: [id; 16],
            label: label.into(),
            db_key: new_key(),
            created_at_ms: 0,
            account_id: [id; 16],
            origin: true,
            requested_by: None,
            removed: false,
        };
        s.add_persona(&row(1, "club")).unwrap();
        s.add_persona(&row(2, "club 2")).unwrap();
        assert_eq!(free_label(&s, "club").unwrap(), "club 3");
        assert_eq!(free_label(&s, "work").unwrap(), "work");
        let long = "x".repeat(MAX_LABEL_CHARS);
        s.add_persona(&row(3, &long)).unwrap();
        let next = free_label(&s, &long).unwrap();
        assert_eq!(next.chars().count(), MAX_LABEL_CHARS);
        assert!(next.ends_with(" 2"));

        let mut events = Vec::new();
        on_add(&mut s, [9; 16], [8; 16], "club", [7; 16], 5, &mut events).unwrap();
        on_add(&mut s, [9; 16], [8; 16], "club", [7; 16], 5, &mut events).unwrap();
        assert_eq!(events.len(), 1, "a repeated PersonaAdd changes nothing");
        let added = s
            .personas()
            .unwrap()
            .into_iter()
            .find(|p| p.persona_id == [9; 16])
            .unwrap();
        assert_eq!(added.label, "club 3");
        assert_eq!(added.requested_by, Some([7; 16]));
        assert!(!added.origin);

        on_removed(&mut s, [9; 16], &mut events).unwrap();
        on_removed(&mut s, [9; 16], &mut events).unwrap();
        assert_eq!(events.len(), 2, "removed once");
    }
}
