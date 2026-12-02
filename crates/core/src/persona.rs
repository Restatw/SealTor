//! Personas (docs/GROUPS.md §3): separate accounts that the main account
//! keeps in `<data dir>/personas/<id>/`, each with its own database, keys,
//! mailboxes and network footprint.
//!
//! The main account holds each persona's database key, so unlocking it
//! unlocks them. Opening a persona is an ordinary [`Core::open`]; what makes
//! it behave as a persona is the mark in its own database, so a persona can
//! never be opened as an ordinary account by mistake.

use crate::{Core, CoreError, DbSecret, Result, now_ms};
use rand_core::RngCore;
use sealtor_storage::PersonaRow;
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

/// A persona fetches its mailboxes every 1–3 minutes, on its own schedule.
const FETCH_MIN: Duration = Duration::from_secs(60);
const FETCH_MAX: Duration = Duration::from_secs(180);

/// A persona of this account, as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersonaInfo {
    /// Hex; also the name of its directory.
    pub id: String,
    pub label: String,
}

/// What it takes to open a persona with [`Core::open`].
pub struct PersonaOpen {
    pub info: PersonaInfo,
    pub data_dir: PathBuf,
    pub secret: DbSecret,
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

/// How long a persona waits between mailbox fetches.
pub(crate) fn fetch_interval() -> Duration {
    let span = (FETCH_MAX - FETCH_MIN).as_millis() as u64;
    FETCH_MIN + Duration::from_millis(random_below(span + 1))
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
    let n = label.chars().count();
    if n == 0 || n > MAX_LABEL_CHARS || label.chars().any(char::is_control) {
        return Err(CoreError::BadLabel);
    }
    Ok(label.to_owned())
}

fn dir_of(main_dir: &Path, id: &[u8; 16]) -> PathBuf {
    main_dir.join(PERSONAS_DIR).join(hex::encode(id))
}

fn open_info(main_dir: &Path, row: PersonaRow) -> PersonaOpen {
    PersonaOpen {
        info: PersonaInfo {
            id: hex::encode(row.persona_id),
            label: row.label,
        },
        data_dir: dir_of(main_dir, &row.persona_id),
        secret: DbSecret::RawKey(row.db_key),
    }
}

fn parse_id(id: &str) -> Result<[u8; 16]> {
    hex::decode(id)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| CoreError::UnknownPersona(id.to_owned()))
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
        Ok(self.persona_configs().await?.into_iter().map(|p| p.info).collect())
    }

    /// Everything needed to open each persona.
    pub async fn persona_configs(&self) -> Result<Vec<PersonaOpen>> {
        self.main_only()?;
        let dir = self.inner.data_dir.clone();
        let rows = self.inner.db(|s| s.personas()).await?;
        Ok(rows.into_iter().map(|r| open_info(&dir, r)).collect())
    }

    /// Creates a new persona with a random key and an account of its own.
    /// It is not opened: open it with [`Core::open`] and the returned config.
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
        let mut key = Zeroizing::new([0u8; 32]);
        rand_core::OsRng.fill_bytes(key.as_mut());
        let dir = dir_of(&self.inner.data_dir, &id);
        let row = PersonaRow {
            persona_id: id,
            label,
            db_key: key,
            created_at_ms: now_ms(),
        };
        {
            let (dir, key) = (dir.clone(), row.db_key.clone());
            tokio::task::spawn_blocking(move || Core::create_persona_db(&dir, &key))
                .await
                .map_err(|e| CoreError::Internal(e.to_string()))??;
        }
        let stored = row.clone();
        if let Err(e) = self.inner.db(move |s| s.add_persona(&stored)).await {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
        Ok(open_info(&self.inner.data_dir, row))
    }

    fn create_persona_db(dir: &Path, key: &Zeroizing<[u8; 32]>) -> Result<()> {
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

    /// Forgets a persona and deletes its directory. It must be closed (its
    /// [`Core`] dropped) first, or this fails with [`CoreError::Busy`].
    pub async fn delete_persona(&self, id: &str) -> Result<PersonaInfo> {
        self.main_only()?;
        let pid = parse_id(id)?;
        let dir = dir_of(&self.inner.data_dir, &pid);
        let info = self
            .personas()
            .await?
            .into_iter()
            .find(|p| p.id == hex::encode(pid))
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
    }

    #[test]
    fn delays_stay_in_range() {
        for _ in 0..1000 {
            assert!(send_delay() <= SEND_JITTER_MS);
            let f = fetch_interval();
            assert!(f >= FETCH_MIN && f <= FETCH_MAX);
            assert!(first_fetch_delay() < FETCH_MIN);
        }
    }
}
