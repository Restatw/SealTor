//! Encrypted local storage.
//!
//! [`Store`] is synchronous (rusqlite). Async callers must run it on a
//! blocking thread (see `sealtor-core`). All multi-row updates are done in a
//! single transaction so a crash never leaves messages and outbox out of sync.
//! Transactions are SQLite savepoints, so they nest: [`Store::atomic`] can wrap
//! several of these methods (e.g. "advance Olm ratchet + store message") into one.

mod migrations;

use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroizing;

pub type Id16 = [u8; 16];

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("wrong passphrase or not a SealTor database")]
    BadKey,
    #[error("database already initialized")]
    AlreadyInitialized,
    #[error("database schema v{found} is newer than this build supports (v{supported})")]
    TooNew { found: u32, supported: u32 },
    #[error("corrupt row: {0}")]
    Corrupt(&'static str),
}

pub type Result<T> = std::result::Result<T, StorageError>;

/// How the database is unlocked.
pub enum DbKey<'a> {
    /// 32-byte key already derived by the caller (Argon2id or a platform key store).
    /// Passed to SQLCipher in raw form, bypassing its built-in PBKDF2.
    Raw(&'a [u8; 32]),
    /// M1 databases: passphrase handed to SQLCipher's own KDF. Only used to migrate.
    LegacyPassphrase(&'a str),
}

/// Serializes keying and re-keying, which SQLCipher does not make thread-safe.
fn keying_lock() -> std::sync::MutexGuard<'static, ()> {
    static KEYING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    KEYING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Waits until SQLCipher is fully initialized, once per process.
///
/// `sqlite3_initialize` marks SQLite initialized *before* it runs SQLCipher's
/// own global init, so a connection opened by another thread meanwhile is
/// keyed against an uninitialized SQLCipher and fails ("sqlcipher not
/// initialized"). That can be our own first connections or Arti's (it uses the
/// same SQLite). So before any database is opened, a probe connection is keyed
/// until that works; it then stays open for the life of the process, which
/// also keeps SQLCipher's crypto provider from being torn down when the last
/// real connection closes.
fn sqlcipher_ready() {
    static PIN: std::sync::OnceLock<std::sync::Mutex<Option<Connection>>> = std::sync::OnceLock::new();
    PIN.get_or_init(|| {
        let _guard = keying_lock();
        for _ in 0..500 {
            let probe = Connection::open_in_memory()
                .and_then(|c| c.pragma_update(None, "key", "probe").map(|_| c))
                .and_then(|c| {
                    c.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(()))
                        .map(|_| c)
                });
            if let Ok(c) = probe {
                return std::sync::Mutex::new(Some(c));
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        std::sync::Mutex::new(None) // let the real open report the error
    });
}

fn raw_key_literal(key: &[u8; 32]) -> Zeroizing<String> {
    use std::fmt::Write;
    let mut s = Zeroizing::new(String::with_capacity(67));
    s.push_str("x'");
    for b in key {
        let _ = write!(s, "{b:02x}");
    }
    s.push('\'');
    s
}

#[derive(Debug, Clone)]
pub struct LocalIdentity {
    pub account_id: Id16,
    pub account_secret: Vec<u8>,
    pub device_id: Id16,
    pub device_secret: Vec<u8>,
    pub device_cert: Vec<u8>,
    pub device_name: String,
}

/// Where a contact's device can be reached via a relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContactMailbox {
    pub relay_address: String,
    pub mailbox_id: Id16,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ContactDevice {
    pub device_id: Id16,
    pub device_cert: Vec<u8>,
    pub address: Option<String>,
    pub mailboxes: Vec<ContactMailbox>,
    /// Version of `address` + `mailboxes`; older updates are ignored.
    pub routes_version: u64,
    /// Olm keys from the device's signed bundle (`None` for pre-M4 contacts).
    pub olm_identity: Option<[u8; 32]>,
    pub olm_fallback: Option<[u8; 32]>,
    /// One-time token from their invite, presented until our session is confirmed.
    pub intro_token: Option<[u8; 16]>,
    /// Their signed `DeviceBundle` (forwarded to our own other devices).
    pub bundle: Option<Vec<u8>>,
    /// Attach our introduction to the next message even if the session is
    /// confirmed (e.g. they need our new bundle).
    pub send_intro: bool,
}

/// One of our own mailboxes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MyMailbox {
    pub relay_address: String,
    pub mailbox_id: Id16,
    pub fetch_secret: [u8; 32],
    /// Replaced by a newer mailbox: still read, no longer advertised.
    pub retired_at_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contact {
    pub account_id: Id16,
    pub name: String,
    pub verified: bool,
    pub devices: Vec<ContactDevice>,
    /// The hidden row holding our own *other* devices.
    pub is_self: bool,
    /// Newest signed device list of the account, if known.
    pub device_list: Option<Vec<u8>>,
    pub device_list_version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    /// User-visible text.
    Text = 0,
    /// Protocol message (e.g. routes update); stored for de-duplication and
    /// delivery, hidden from history. `body` holds the encoded content.
    Control = 1,
    /// User-visible file. `body` is the 16-byte file id; the file is
    /// `(sender_account, file id)` in the files table.
    File = 2,
    /// One piece of a file being sent, hidden from history. Outgoing: `body`
    /// is the file id followed by the chunk index (u32 big-endian); the data
    /// is read from the files table when sealing. Incoming: empty.
    FileChunk = 3,
}

impl MessageKind {
    fn from_i64(v: i64) -> Result<Self> {
        Ok(match v {
            0 => Self::Text,
            1 => Self::Control,
            2 => Self::File,
            3 => Self::FileChunk,
            _ => return Err(StorageError::Corrupt("message kind")),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageState {
    Pending = 0,
    /// Acked directly by at least one recipient device.
    Delivered = 1,
    Received = 2,
    /// Handed to a relay mailbox (not yet confirmed by the recipient).
    Relayed = 3,
    /// Every recipient device refused it permanently.
    Failed = 4,
}

impl MessageState {
    fn from_i64(v: i64) -> Result<Self> {
        Ok(match v {
            0 => Self::Pending,
            1 => Self::Delivered,
            2 => Self::Received,
            3 => Self::Relayed,
            4 => Self::Failed,
            _ => return Err(StorageError::Corrupt("message state")),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredMessage {
    pub message_id: Uuid,
    pub peer_account: Id16,
    pub sender_account: Id16,
    pub sender_device: Id16,
    pub counter: u64,
    pub outgoing: bool,
    pub body: Vec<u8>,
    pub sent_at_ms: u64,
    pub received_at_ms: Option<u64>,
    pub state: MessageState,
    /// Hybrid logical clock of the sender; the conversation sort key.
    pub hlc: u64,
    pub kind: MessageKind,
}

/// One (message, target device) pair that is due for delivery.
#[derive(Debug, Clone)]
pub struct OutboxItem {
    pub message: StoredMessage,
    pub target_device: Id16,
    /// Direct address, if the device has one.
    pub address: Option<String>,
    /// Relay mailboxes of the device (fallback, or the only route in mobile mode).
    pub mailboxes: Vec<ContactMailbox>,
    pub attempts: u32,
    /// The Olm-encrypted inner message (postcard `Sealed`) from an earlier
    /// attempt. Retries reuse it so the ratchet only advances once per message;
    /// only the sealed-sender envelope around it is made anew each time.
    pub olm_inner: Option<Vec<u8>>,
    /// A whole envelope cached by a version before schema v11; sent as is.
    pub sealed: Option<Vec<u8>>,
    /// The target is one of our own devices (a sync copy, not the recipient).
    pub own_device: bool,
}

/// Whether all of a file's chunks are here and match its hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileStatus {
    Incomplete = 0,
    Complete = 1,
    /// Every chunk arrived, but together they do not match the hash.
    Corrupt = 2,
}

impl FileStatus {
    fn from_i64(v: i64) -> Result<Self> {
        Ok(match v {
            0 => Self::Incomplete,
            1 => Self::Complete,
            2 => Self::Corrupt,
            _ => return Err(StorageError::Corrupt("file status")),
        })
    }
}

/// What the sender says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMeta {
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub chunks: u32,
}

/// A file (sent or received) and how much of it is here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredFile {
    pub owner_account: Id16,
    pub file_id: Id16,
    /// `None` while only chunks have arrived.
    pub meta: Option<FileMeta>,
    pub status: FileStatus,
    /// Chunks stored so far.
    pub received: u32,
}

pub struct Store {
    conn: Connection,
    /// Picks how long each new outbox row waits before its first attempt
    /// (personas spread their copies over time; see [`Store::set_send_delay`]).
    send_delay: Option<fn() -> u64>,
}

/// A group as its persona keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub group_id: Id16,
    /// 0 joining, 1 member, 2 left.
    pub state: u8,
    pub my_name: String,
    pub inviter: Option<Id16>,
    /// 0 relay, 1 mixed, 2 Tor.
    pub transport: u8,
    /// Our own onion service on, where the transport allows it.
    pub direct: bool,
}

/// A private relay's access code (if we have one) and whether it refused us.
pub type RelayAccess = (String, Option<[u8; 16]>, bool);

/// A join request (`manual`: waiting for an admin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRequest {
    pub account_id: Id16,
    pub name: String,
    pub manual: bool,
}

/// A persona as the main account keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaRow {
    pub persona_id: Id16,
    pub label: String,
    pub db_key: Zeroizing<[u8; 32]>,
    pub created_at_ms: u64,
    /// The persona's account. On a device that did not create it, the copy
    /// here is a separate account until the creator links it.
    pub account_id: Id16,
    /// Created on this device.
    pub origin: bool,
    /// The own device that asked this one to add the persona.
    pub requested_by: Option<Id16>,
    /// Deleted on another device; erased here once it is closed.
    pub removed: bool,
}

fn id16(v: Vec<u8>) -> Result<Id16> {
    v.try_into().map_err(|_| StorageError::Corrupt("id length"))
}

fn uuid_of(v: Vec<u8>) -> Result<Uuid> {
    Uuid::from_slice(&v).map_err(|_| StorageError::Corrupt("uuid"))
}

fn key32(v: Option<Vec<u8>>) -> Result<Option<[u8; 32]>> {
    v.map(|v| v.try_into().map_err(|_| StorageError::Corrupt("key length")))
        .transpose()
}

fn hex_id(id: &Id16) -> String {
    id.iter().take(4).map(|b| format!("{b:02x}")).collect()
}

fn zstring(v: String) -> Zeroizing<String> {
    Zeroizing::new(v)
}

impl Store {
    /// Opens (or creates) an encrypted database at `path`.
    pub fn open(path: &Path, key: DbKey<'_>) -> Result<Self> {
        sqlcipher_ready();
        Self::setup(Connection::open(path)?, key)
    }

    /// In-memory encrypted database, for tests.
    pub fn open_in_memory(key: DbKey<'_>) -> Result<Self> {
        sqlcipher_ready();
        Self::setup(Connection::open_in_memory()?, key)
    }

    fn setup(conn: Connection, key: DbKey<'_>) -> Result<Self> {
        {
            let _guard = keying_lock();
            // Must be the first statement on the connection.
            match key {
                DbKey::Raw(k) => conn.pragma_update(None, "key", raw_key_literal(k).as_str())?,
                DbKey::LegacyPassphrase(p) => conn.pragma_update(None, "key", p)?,
            }
            // A wrong key surfaces on first read.
            if conn
                .query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
                .is_err()
            {
                return Err(StorageError::BadKey);
            }
        }
        conn.execute_batch(
            "PRAGMA foreign_keys = ON;
             PRAGMA secure_delete = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;",
        )?;
        let mut store = Self { conn, send_delay: None };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&mut self) -> Result<()> {
        let current: u32 = self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let supported = migrations::MIGRATIONS.len() as u32;
        if current > supported {
            return Err(StorageError::TooNew {
                found: current,
                supported,
            });
        }
        for (i, sql) in migrations::MIGRATIONS.iter().enumerate().skip(current as usize) {
            let tx = self.conn.savepoint()?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", (i + 1) as u32)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Re-encrypts the whole database under a new raw key.
    pub fn rekey(&self, new_key: &[u8; 32]) -> Result<()> {
        // Rekey rewrites every page; do it outside WAL mode to keep it a single atomic file rewrite.
        let _guard = keying_lock();
        self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        self.conn
            .pragma_update_and_check(None, "journal_mode", "DELETE", |_| Ok(()))?;
        self.conn
            .pragma_update(None, "rekey", raw_key_literal(new_key).as_str())?;
        self.conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
        Ok(())
    }

    /// This device's transport service key (onion identity seed). Created on
    /// first use with `generate`, then stable forever: it fixes the .onion address.
    pub fn service_key(&self, generate: impl FnOnce() -> [u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
        let existing: Option<Vec<u8>> =
            self.conn
                .query_row("SELECT service_key FROM local_device WHERE id = 1", [], |r| r.get(0))?;
        if let Some(k) = existing {
            let k = Zeroizing::new(k);
            let arr: [u8; 32] = k
                .as_slice()
                .try_into()
                .map_err(|_| StorageError::Corrupt("service key"))?;
            return Ok(Zeroizing::new(arr));
        }
        let fresh = Zeroizing::new(generate());
        let n = self.conn.execute(
            "UPDATE local_device SET service_key = ?1 WHERE id = 1 AND service_key IS NULL",
            [&fresh[..]],
        )?;
        if n != 1 {
            return Err(StorageError::Corrupt("local device missing"));
        }
        Ok(fresh)
    }

    /// Runs `f` as one transaction: everything it does is committed together,
    /// or rolled back if it returns an error.
    pub fn atomic<R, E: From<StorageError>>(
        &mut self,
        f: impl FnOnce(&mut Self) -> std::result::Result<R, E>,
    ) -> std::result::Result<R, E> {
        self.conn
            .execute_batch("SAVEPOINT atomic")
            .map_err(StorageError::from)?;
        match f(self) {
            Ok(r) => {
                self.conn.execute_batch("RELEASE atomic").map_err(StorageError::from)?;
                Ok(r)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK TO atomic; RELEASE atomic");
                Err(e)
            }
        }
    }

    /// Replaces the onion service identity (address rotation).
    pub fn set_service_key(&self, key: &[u8; 32]) -> Result<()> {
        self.conn
            .execute("UPDATE local_device SET service_key = ?1 WHERE id = 1", [&key[..]])?;
        Ok(())
    }

    // ---------------- E2EE state ----------------

    /// Our Olm account pickle and public bundle, if created yet.
    pub fn olm_state(&self) -> Result<Option<(Zeroizing<String>, Vec<u8>)>> {
        let row: (Option<String>, Option<Vec<u8>>) = self.conn.query_row(
            "SELECT olm_account, olm_bundle FROM local_device WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(match row {
            (Some(p), Some(b)) => Some((zstring(p), b)),
            _ => None,
        })
    }

    pub fn init_olm_state(&self, pickle: &str, bundle: &[u8]) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE local_device SET olm_account = ?1, olm_bundle = ?2 WHERE id = 1 AND olm_account IS NULL",
            params![pickle, bundle],
        )?;
        if n != 1 {
            return Err(StorageError::Corrupt("olm account already exists"));
        }
        Ok(())
    }

    /// Stores the account key on this device (it becomes the primary device).
    pub fn set_account_secret(&self, secret: &[u8]) -> Result<()> {
        self.conn
            .execute("UPDATE local_account SET account_secret = ?1 WHERE id = 1", [secret])?;
        Ok(())
    }

    /// When the Olm fallback key was last replaced (0 = never).
    pub fn fallback_rotated_ms(&self) -> Result<u64> {
        let v: i64 = self
            .conn
            .query_row("SELECT fallback_rotated_ms FROM local_device WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        Ok(v as u64)
    }

    pub fn set_fallback_rotated_ms(&self, now_ms: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE local_device SET fallback_rotated_ms = ?1 WHERE id = 1",
            [now_ms as i64],
        )?;
        Ok(())
    }

    /// Stores a rotated Olm account and its new bundle, and asks every known
    /// device (contacts' and our own) for a fresh introduction carrying it.
    pub fn store_fallback_rotation(&mut self, pickle: &str, bundle: &[u8], now_ms: u64) -> Result<()> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "UPDATE local_device SET olm_account = ?1, olm_bundle = ?2, fallback_rotated_ms = ?3 WHERE id = 1",
            params![pickle, bundle, now_ms as i64],
        )?;
        tx.execute("UPDATE contact_devices SET send_intro = 1", [])?;
        tx.commit()?;
        Ok(())
    }

    pub fn olm_account(&self) -> Result<Zeroizing<String>> {
        let p: Option<String> = self
            .conn
            .query_row("SELECT olm_account FROM local_device WHERE id = 1", [], |r| r.get(0))?;
        p.map(zstring).ok_or(StorageError::Corrupt("olm account missing"))
    }

    pub fn set_olm_account(&self, pickle: &str) -> Result<()> {
        self.conn
            .execute("UPDATE local_device SET olm_account = ?1 WHERE id = 1", [pickle])?;
        Ok(())
    }

    /// Sessions with a device, most recently used first (the one to send with).
    pub fn olm_sessions(&self, device_id: &Id16) -> Result<Vec<(String, Zeroizing<String>)>> {
        let mut stmt = self.conn.prepare(
            "SELECT session_id, pickle FROM olm_sessions WHERE device_id = ?1 ORDER BY last_used_ms DESC, rowid DESC",
        )?;
        let rows = stmt.query_map([&device_id[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
        })?;
        rows.map(|r| {
            let (id, p) = r?;
            Ok((id, zstring(p)))
        })
        .collect()
    }

    pub fn save_olm_session(&self, device_id: &Id16, session_id: &str, pickle: &str, now_ms: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO olm_sessions (device_id, session_id, pickle, last_used_ms) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_id, session_id) DO UPDATE SET pickle = excluded.pickle, last_used_ms = excluded.last_used_ms",
            params![&device_id[..], session_id, pickle, now_ms as i64],
        )?;
        Ok(())
    }

    // ---------------- routes & invites ----------------

    /// `(routes version, last listening address)` of this device.
    pub fn local_routes(&self) -> Result<(u64, Option<String>)> {
        Ok(self.conn.query_row(
            "SELECT routes_version, last_address FROM local_device WHERE id = 1",
            [],
            |r| Ok((r.get::<_, i64>(0)? as u64, r.get(1)?)),
        )?)
    }

    pub fn set_local_routes(&self, version: u64, last_address: Option<&str>) -> Result<()> {
        self.conn.execute(
            "UPDATE local_device SET routes_version = ?1, last_address = ?2 WHERE id = 1",
            params![version as i64, last_address],
        )?;
        Ok(())
    }

    /// Delays every new outbox row by `delay()` milliseconds before its first attempt.
    pub fn set_send_delay(&mut self, delay: Option<fn() -> u64>) {
        self.send_delay = delay;
    }

    /// Whether this database belongs to a persona.
    pub fn is_persona(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT persona FROM local_account WHERE id = 1", [], |r| {
                r.get::<_, i64>(0)
            })
            .optional()?
            .is_some_and(|v| v != 0))
    }

    pub fn mark_persona(&self) -> Result<()> {
        self.conn
            .execute("UPDATE local_account SET persona = 1 WHERE id = 1", [])?;
        Ok(())
    }

    /// Records a persona. Fails if the id or the label is taken.
    pub fn add_persona(&self, p: &PersonaRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO personas (persona_id, label, db_key, created_at_ms, account_id, origin, requested_by, removed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                &p.persona_id[..],
                p.label,
                &p.db_key[..],
                p.created_at_ms as i64,
                &p.account_id[..],
                p.origin as i64,
                p.requested_by.as_ref().map(|d| d.to_vec()),
                p.removed as i64
            ],
        )?;
        Ok(())
    }

    /// All personas (removed ones included), oldest first.
    pub fn personas(&self) -> Result<Vec<PersonaRow>> {
        let mut q = self.conn.prepare(
            "SELECT persona_id, label, db_key, created_at_ms, account_id, origin, requested_by, removed
             FROM personas ORDER BY created_at_ms, label",
        )?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                Zeroizing::new(r.get::<_, Vec<u8>>(2)?),
                r.get::<_, i64>(3)?,
                r.get::<_, Vec<u8>>(4)?,
                r.get::<_, i64>(5)?,
                r.get::<_, Option<Vec<u8>>>(6)?,
                r.get::<_, i64>(7)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (id, label, key, created, account, origin, requested_by, removed) = row?;
            let key: [u8; 32] = key
                .as_slice()
                .try_into()
                .map_err(|_| StorageError::Corrupt("persona key length"))?;
            out.push(PersonaRow {
                persona_id: id16(id)?,
                label,
                db_key: Zeroizing::new(key),
                created_at_ms: created as u64,
                account_id: id16(account)?,
                origin: origin != 0,
                requested_by: requested_by.map(id16).transpose()?,
                removed: removed != 0,
            });
        }
        Ok(out)
    }

    /// Marks a persona as deleted on another device. Returns whether it existed.
    pub fn set_persona_removed(&self, persona_id: &Id16) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE personas SET removed = 1 WHERE persona_id = ?1",
            [&persona_id[..]],
        )? > 0)
    }

    /// Forgets a persona. Returns whether it existed.
    pub fn remove_persona(&self, persona_id: &Id16) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM personas WHERE persona_id = ?1", [&persona_id[..]])?
            > 0)
    }

    // ---------------- groups ----------------

    /// The group of this persona (a persona has at most one).
    pub fn group(&self) -> Result<Option<GroupRow>> {
        self.conn
            .query_row(
                "SELECT group_id, state, my_name, inviter, transport, direct FROM groups ORDER BY created_at_ms LIMIT 1",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Option<Vec<u8>>>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                },
            )
            .optional()?
            .map(|(id, state, my_name, inviter, transport, direct)| {
                Ok(GroupRow {
                    group_id: id16(id)?,
                    state: state as u8,
                    my_name,
                    inviter: inviter.map(id16).transpose()?,
                    transport: transport as u8,
                    direct: direct != 0,
                })
            })
            .transpose()
    }

    pub fn add_group(&self, g: &GroupRow, now_ms: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO groups (group_id, state, my_name, inviter, created_at_ms, transport, direct)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                &g.group_id[..],
                g.state as i64,
                g.my_name,
                g.inviter.as_ref().map(|i| i.to_vec()),
                now_ms as i64,
                g.transport as i64,
                g.direct as i64
            ],
        )?;
        Ok(())
    }

    pub fn set_group_direct(&self, group_id: &Id16, direct: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE groups SET direct = ?2 WHERE group_id = ?1",
            params![&group_id[..], direct as i64],
        )?;
        Ok(())
    }

    pub fn set_group_state(&self, group_id: &Id16, state: u8) -> Result<()> {
        self.conn.execute(
            "UPDATE groups SET state = ?2 WHERE group_id = ?1",
            params![&group_id[..], state as i64],
        )?;
        Ok(())
    }

    /// Stores a roster version (replacing one with the same version).
    pub fn put_roster(&self, group_id: &Id16, version: u64, roster: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT INTO group_rosters (group_id, version, roster) VALUES (?1, ?2, ?3)
             ON CONFLICT(group_id, version) DO UPDATE SET roster = excluded.roster",
            params![&group_id[..], version as i64, roster],
        )?;
        Ok(())
    }

    /// The newest roster version (postcard).
    pub fn latest_roster(&self, group_id: &Id16) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT roster FROM group_rosters WHERE group_id = ?1 ORDER BY version DESC LIMIT 1",
                [&group_id[..]],
                |r| r.get(0),
            )
            .optional()?)
    }

    pub fn roster_version(&self, group_id: &Id16, version: u64) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT roster FROM group_rosters WHERE group_id = ?1 AND version = ?2",
                params![&group_id[..], version as i64],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Roster versions after `version`, oldest first, at most `limit`.
    pub fn rosters_after(&self, group_id: &Id16, version: u64, limit: u32) -> Result<Vec<Vec<u8>>> {
        let mut q = self.conn.prepare(
            "SELECT roster FROM group_rosters WHERE group_id = ?1 AND version > ?2 ORDER BY version LIMIT ?3",
        )?;
        let rows = q.query_map(params![&group_id[..], version as i64, limit], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn add_group_invite(
        &self,
        token: &[u8; 16],
        group_id: &Id16,
        max_uses: u8,
        expires_at_ms: u64,
        manual: bool,
        now_ms: u64,
    ) -> Result<()> {
        self.conn
            .execute("DELETE FROM group_invites WHERE expires_at_ms <= ?1", [now_ms as i64])?;
        self.conn.execute(
            "INSERT INTO group_invites (token, group_id, max_uses, expires_at_ms, manual) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                &token[..],
                &group_id[..],
                max_uses as i64,
                expires_at_ms as i64,
                manual as i64
            ],
        )?;
        Ok(())
    }

    /// Redeems a group invite token for `account_id`: valid while unexpired
    /// and used by fewer than `max_uses` accounts (or already by this one).
    /// Returns whether the invite is manual.
    pub fn redeem_group_invite(&self, token: &[u8; 16], account_id: &Id16, now_ms: u64) -> Result<Option<bool>> {
        let row: Option<(i64, i64, i64)> = self
            .conn
            .query_row(
                "SELECT max_uses, expires_at_ms, manual FROM group_invites WHERE token = ?1",
                [&token[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((max_uses, expires, manual)) = row else {
            return Ok(None);
        };
        if expires as u64 <= now_ms {
            return Ok(None);
        }
        let (used, mine): (i64, i64) = self.conn.query_row(
            "SELECT count(*), coalesce(sum(account_id = ?2), 0) FROM group_invite_uses WHERE token = ?1",
            params![&token[..], &account_id[..]],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if mine == 0 {
            if used >= max_uses {
                return Ok(None);
            }
            self.conn.execute(
                "INSERT INTO group_invite_uses (token, account_id) VALUES (?1, ?2)",
                params![&token[..], &account_id[..]],
            )?;
        }
        Ok(Some(manual != 0))
    }

    /// Whether `account_id` came in through one of this group's invites,
    /// and whether that invite was manual.
    pub fn group_invitee(&self, group_id: &Id16, account_id: &Id16) -> Result<Option<bool>> {
        Ok(self
            .conn
            .query_row(
                "SELECT max(i.manual) FROM group_invite_uses u JOIN group_invites i ON i.token = u.token
                 WHERE i.group_id = ?1 AND u.account_id = ?2",
                params![&group_id[..], &account_id[..]],
                |r| r.get::<_, Option<i64>>(0),
            )?
            .map(|m| m != 0))
    }

    pub fn put_group_request(&self, group_id: &Id16, req: &GroupRequest, now_ms: u64) -> Result<()> {
        self.conn.execute(
            "INSERT INTO group_requests (group_id, account_id, name, manual, at_ms) VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(group_id, account_id) DO UPDATE SET name = excluded.name, manual = excluded.manual",
            params![
                &group_id[..],
                &req.account_id[..],
                req.name,
                req.manual as i64,
                now_ms as i64
            ],
        )?;
        Ok(())
    }

    pub fn group_requests(&self, group_id: &Id16) -> Result<Vec<GroupRequest>> {
        let mut q = self
            .conn
            .prepare("SELECT account_id, name, manual FROM group_requests WHERE group_id = ?1 ORDER BY at_ms")?;
        let rows = q.query_map([&group_id[..]], |r| {
            Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
        })?;
        rows.map(|row| {
            let (a, name, manual) = row?;
            Ok(GroupRequest {
                account_id: id16(a)?,
                name,
                manual: manual != 0,
            })
        })
        .collect()
    }

    pub fn remove_group_request(&self, group_id: &Id16, account_id: &Id16) -> Result<bool> {
        Ok(self.conn.execute(
            "DELETE FROM group_requests WHERE group_id = ?1 AND account_id = ?2",
            params![&group_id[..], &account_id[..]],
        )? > 0)
    }

    pub fn put_group_leave(&self, group_id: &Id16, account: &[u8; 32], leave: &[u8]) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO group_leaves (group_id, account, leave) VALUES (?1, ?2, ?3)",
            params![&group_id[..], &account[..], leave],
        )?;
        Ok(())
    }

    /// Leaves received (postcard), oldest first.
    pub fn group_leaves(&self, group_id: &Id16) -> Result<Vec<Vec<u8>>> {
        let mut q = self
            .conn
            .prepare("SELECT leave FROM group_leaves WHERE group_id = ?1 ORDER BY rowid")?;
        let rows = q.query_map([&group_id[..]], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn remove_group_leave(&self, group_id: &Id16, account: &[u8; 32]) -> Result<()> {
        self.conn.execute(
            "DELETE FROM group_leaves WHERE group_id = ?1 AND account = ?2",
            params![&group_id[..], &account[..]],
        )?;
        Ok(())
    }

    /// Records a proposal; `false` if it was known.
    pub fn put_proposal(&self, group_id: &Id16, hash: &[u8; 32], proposal: &[u8]) -> Result<bool> {
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO group_proposals (hash, group_id, proposal) VALUES (?1, ?2, ?3)",
            params![&hash[..], &group_id[..], proposal],
        )? > 0)
    }

    /// Proposals (postcard) with their state `(closed, frozen)`, oldest first.
    pub fn proposals(&self, group_id: &Id16) -> Result<Vec<(Vec<u8>, bool, bool)>> {
        let mut q = self
            .conn
            .prepare("SELECT proposal, closed, frozen FROM group_proposals WHERE group_id = ?1 ORDER BY rowid")?;
        let rows = q.query_map([&group_id[..]], |r| {
            Ok((r.get(0)?, r.get::<_, i64>(1)? != 0, r.get::<_, i64>(2)? != 0))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn set_proposal_closed(&self, hash: &[u8; 32]) -> Result<()> {
        self.conn
            .execute("UPDATE group_proposals SET closed = 1 WHERE hash = ?1", [&hash[..]])?;
        Ok(())
    }

    pub fn set_proposal_frozen(&self, hash: &[u8; 32]) -> Result<()> {
        self.conn
            .execute("UPDATE group_proposals SET frozen = 1 WHERE hash = ?1", [&hash[..]])?;
        Ok(())
    }

    /// Records a ballot for a known proposal; `false` if it was known (or the
    /// proposal is not).
    pub fn put_ballot(&self, proposal: &[u8; 32], voter: &[u8; 32], veto: bool, ballot: &[u8]) -> Result<bool> {
        Ok(self.conn.execute(
            "INSERT OR IGNORE INTO group_ballots (proposal, voter, veto, ballot)
             SELECT ?1, ?2, ?3, ?4 WHERE EXISTS (SELECT 1 FROM group_proposals WHERE hash = ?1)",
            params![&proposal[..], &voter[..], veto as i64, ballot],
        )? > 0)
    }

    /// The ballots (postcard) for a proposal.
    pub fn ballots(&self, proposal: &[u8; 32]) -> Result<Vec<Vec<u8>>> {
        let mut q = self
            .conn
            .prepare("SELECT ballot FROM group_ballots WHERE proposal = ?1 ORDER BY rowid")?;
        let rows = q.query_map([&proposal[..]], |r| r.get(0))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Takes this device's next group message number.
    pub fn next_group_seq(&self, group_id: &Id16) -> Result<u64> {
        let seq: i64 = self.conn.query_row(
            "UPDATE groups SET next_seq = next_seq + 1 WHERE group_id = ?1 RETURNING next_seq - 1",
            [&group_id[..]],
            |r| r.get(0),
        )?;
        Ok(seq as u64)
    }

    pub fn put_group_sent(&self, message_id: &Uuid, seq: u64) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO group_sent (message_id, seq) VALUES (?1, ?2)",
            params![&message_id.as_bytes()[..], seq as i64],
        )?;
        Ok(())
    }

    pub fn group_sent_seq(&self, message_id: &Uuid) -> Result<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq FROM group_sent WHERE message_id = ?1",
                [&message_id.as_bytes()[..]],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|s| s as u64))
    }

    /// Notes group message number `seq` from `device`: numbers skipped become
    /// missing (at most `max_new` of them), a missing number that arrives is
    /// no longer missing. The first number seen from a device starts it.
    pub fn observe_group_seq(&self, group_id: &Id16, device: &Id16, seq: u64, now_ms: u64, max_new: u64) -> Result<()> {
        let last: Option<i64> = self
            .conn
            .query_row(
                "SELECT last FROM group_seen WHERE group_id = ?1 AND device = ?2",
                params![&group_id[..], &device[..]],
                |r| r.get(0),
            )
            .optional()?;
        let last = last.map(|l| l as u64);
        self.conn.execute(
            "DELETE FROM group_missing WHERE group_id = ?1 AND device = ?2 AND seq = ?3",
            params![&group_id[..], &device[..], seq as i64],
        )?;
        if let Some(last) = last
            && seq > last + 1
        {
            for missing in (last + 1..seq).rev().take(max_new as usize) {
                self.conn.execute(
                    "INSERT OR IGNORE INTO group_missing (group_id, device, seq, since_ms) VALUES (?1, ?2, ?3, ?4)",
                    params![&group_id[..], &device[..], missing as i64, now_ms as i64],
                )?;
            }
        }
        if last.is_none_or(|l| seq > l) {
            self.conn.execute(
                "INSERT INTO group_seen (group_id, device, last) VALUES (?1, ?2, ?3)
                 ON CONFLICT(group_id, device) DO UPDATE SET last = excluded.last",
                params![&group_id[..], &device[..], seq as i64],
            )?;
        }
        Ok(())
    }

    /// Takes the numbers missing since before `before_ms`: (device, how many).
    pub fn take_group_missing(&self, group_id: &Id16, before_ms: u64) -> Result<Vec<(Id16, u64)>> {
        let mut q = self.conn.prepare(
            "SELECT device, count(*) FROM group_missing WHERE group_id = ?1 AND since_ms < ?2 GROUP BY device",
        )?;
        let rows: Vec<(Vec<u8>, i64)> = q
            .query_map(params![&group_id[..], before_ms as i64], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        self.conn.execute(
            "DELETE FROM group_missing WHERE group_id = ?1 AND since_ms < ?2",
            params![&group_id[..], before_ms as i64],
        )?;
        rows.into_iter().map(|(d, n)| Ok((id16(d)?, n as u64))).collect()
    }

    /// Sets (or clears) a relay's access code; a new code is not refused yet.
    pub fn set_relay_code(&self, relay: &str, code: Option<&[u8; 16]>) -> Result<()> {
        self.conn.execute(
            "INSERT INTO relay_access (relay_address, code, refused) VALUES (?1, ?2, 0)
             ON CONFLICT(relay_address) DO UPDATE SET code = excluded.code, refused = 0",
            params![relay, code.map(|c| c.to_vec())],
        )?;
        Ok(())
    }

    /// Notes that a relay refused us for a missing or wrong access code.
    pub fn set_relay_refused(&self, relay: &str, refused: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO relay_access (relay_address, code, refused) VALUES (?1, NULL, ?2)
             ON CONFLICT(relay_address) DO UPDATE SET refused = excluded.refused",
            params![relay, refused as i64],
        )?;
        Ok(())
    }

    /// Every relay with a code or a refusal: (address, code, refused).
    pub fn relay_access(&self) -> Result<Vec<RelayAccess>> {
        let mut q = self
            .conn
            .prepare("SELECT relay_address, code, refused FROM relay_access")?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<Vec<u8>>>(1)?,
                r.get::<_, i64>(2)? != 0,
            ))
        })?;
        rows.map(|row| {
            let (a, c, refused) = row?;
            let code = c
                .map(|c| <[u8; 16]>::try_from(c.as_slice()).map_err(|_| StorageError::Corrupt("access code length")))
                .transpose()?;
            Ok((a, code, refused))
        })
        .collect()
    }

    /// Blocks or unblocks an account locally.
    pub fn set_blocked(&self, account_id: &Id16, blocked: bool) -> Result<()> {
        if blocked {
            self.conn.execute(
                "INSERT OR IGNORE INTO blocked (account_id) VALUES (?1)",
                [&account_id[..]],
            )?;
        } else {
            self.conn
                .execute("DELETE FROM blocked WHERE account_id = ?1", [&account_id[..]])?;
        }
        Ok(())
    }

    pub fn blocked_accounts(&self) -> Result<Vec<Id16>> {
        let mut q = self.conn.prepare("SELECT account_id FROM blocked")?;
        let rows = q.query_map([], |r| r.get::<_, Vec<u8>>(0))?;
        rows.map(|r| id16(r?)).collect()
    }

    pub fn is_blocked(&self, account_id: &Id16) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT 1 FROM blocked WHERE account_id = ?1", [&account_id[..]], |_| {
                Ok(())
            })
            .optional()?
            .is_some())
    }

    /// Renames a contact (a numeric suffix is added if the name is taken).
    pub fn rename_contact(&self, account_id: &Id16, name: &str) -> Result<String> {
        let mut candidate = name.to_owned();
        let mut n = 2;
        loop {
            let taken: Option<Vec<u8>> = self
                .conn
                .query_row("SELECT account_id FROM contacts WHERE name = ?1", [&candidate], |r| {
                    r.get(0)
                })
                .optional()?;
            match taken {
                Some(a) if a == account_id[..] => return Ok(candidate),
                Some(_) => {
                    candidate = format!("{name}-{n}");
                    n += 1;
                }
                None => break,
            }
        }
        self.conn.execute(
            "UPDATE contacts SET name = ?2 WHERE account_id = ?1",
            params![&account_id[..], candidate],
        )?;
        Ok(candidate)
    }

    /// Fast path settings that differ from the defaults: `(name, on)`.
    pub fn fast_settings(&self) -> Result<Vec<(String, bool)>> {
        let mut q = self.conn.prepare("SELECT name, value FROM fast_settings")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    pub fn set_fast_setting(&self, name: &str, on: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO fast_settings (name, value) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET value = excluded.value",
            params![name, on as i64],
        )?;
        Ok(())
    }

    /// A contact's fast path overrides: `(option, on)`; missing = inherit.
    pub fn contact_fast(&self, account_id: &Id16) -> Result<Vec<(String, bool)>> {
        let mut q = self
            .conn
            .prepare("SELECT name, value FROM fast_contact WHERE account_id = ?1")?;
        let rows = q.query_map([&account_id[..]], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)))?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Sets (`Some`) or clears (`None`, back to inherit) one override.
    pub fn set_contact_fast(&self, account_id: &Id16, name: &str, on: Option<bool>) -> Result<()> {
        match on {
            Some(on) => self.conn.execute(
                "INSERT INTO fast_contact (account_id, name, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT(account_id, name) DO UPDATE SET value = excluded.value",
                params![&account_id[..], name, on as i64],
            )?,
            None => self.conn.execute(
                "DELETE FROM fast_contact WHERE account_id = ?1 AND name = ?2",
                params![&account_id[..], name],
            )?,
        };
        Ok(())
    }

    /// Registers a one-time invite token. Also forgets expired ones.
    pub fn add_invite_token(&self, token: &[u8; 16], now_ms: u64, expires_at_ms: u64) -> Result<()> {
        self.conn
            .execute("DELETE FROM invite_tokens WHERE expires_at_ms <= ?1", [now_ms as i64])?;
        self.conn.execute(
            "INSERT INTO invite_tokens (token, expires_at_ms) VALUES (?1, ?2)",
            params![&token[..], expires_at_ms as i64],
        )?;
        Ok(())
    }

    /// Redeems a token for `account_id`. Valid if unexpired and unused, or
    /// already bound to that same account (its other devices introduce
    /// themselves with it too).
    pub fn redeem_invite_token(&self, token: &[u8; 16], account_id: &Id16, now_ms: u64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE invite_tokens SET used_by_account = ?2
             WHERE token = ?1 AND expires_at_ms > ?3
               AND ((used_by_account IS NULL AND used_by_device IS NULL) OR used_by_account = ?2)",
            params![&token[..], &account_id[..], now_ms as i64],
        )?;
        Ok(n == 1)
    }

    /// Pending "link this device to an account" token and its expiry.
    pub fn link_token(&self) -> Result<Option<([u8; 16], u64)>> {
        let row: (Option<Vec<u8>>, Option<i64>) = self.conn.query_row(
            "SELECT link_token, link_expires_ms FROM local_device WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        Ok(match row {
            (Some(t), Some(e)) => Some((id16(t)?, e as u64)),
            _ => None,
        })
    }

    pub fn set_link_token(&self, token: Option<(&[u8; 16], u64)>) -> Result<()> {
        self.conn.execute(
            "UPDATE local_device SET link_token = ?1, link_expires_ms = ?2 WHERE id = 1",
            params![token.map(|t| t.0.to_vec()), token.map(|t| t.1 as i64)],
        )?;
        Ok(())
    }

    /// Joins this (fresh) device to another account: replaces the throwaway
    /// account it was created with. Its old self row, invites and link token go.
    pub fn apply_link(&mut self, account_id: &Id16, device_cert: &[u8], olm_bundle: &[u8]) -> Result<()> {
        let tx = self.conn.savepoint()?;
        let others: i64 = tx.query_row("SELECT count(*) FROM contacts WHERE is_self = 0", [], |r| r.get(0))?;
        if others > 0 {
            return Err(StorageError::Corrupt("cannot link a device that has contacts"));
        }
        tx.execute("DELETE FROM contacts", [])?;
        tx.execute("DELETE FROM invite_tokens", [])?;
        tx.execute("DELETE FROM messages", [])?;
        // The account key stays with the primary device: none here.
        tx.execute(
            "UPDATE local_account SET account_id = ?1, account_secret = X'' WHERE id = 1",
            [&account_id[..]],
        )?;
        tx.execute(
            "UPDATE local_device SET device_cert = ?1, olm_bundle = ?2, link_token = NULL, link_expires_ms = NULL
             WHERE id = 1",
            params![device_cert, olm_bundle],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// A cheap fingerprint of everything an incoming message could change.
    /// For invariant checks (tests, fuzzing): a refused message must leave it equal.
    pub fn state_fingerprint(&self) -> Result<String> {
        const QUERIES: &[&str] = &[
            "SELECT count(*) || '/' || coalesce(sum(length(body)), 0) FROM messages",
            "SELECT count(*) FROM outbox",
            "SELECT group_concat(hex(account_id) || name || verified || coalesce(device_list_version, 0), ',') FROM contacts",
            "SELECT group_concat(hex(device_id) || coalesce(address, '') || routes_version || coalesce(length(bundle), 0)
                                 || send_intro, ',') FROM contact_devices",
            "SELECT count(*) FROM contact_mailboxes",
            "SELECT group_concat(session_id || last_used_ms || length(pickle), ',') FROM olm_sessions",
            "SELECT count(*) || coalesce(group_concat(hex(used_by_account), ','), '') FROM invite_tokens",
            "SELECT hex(account_id) FROM local_account",
            "SELECT length(olm_account) || '/' || routes_version || '/' || coalesce(hex(link_token), '') FROM local_device",
            "SELECT group_concat(hex(file_id) || coalesce(name, '') || coalesce(size, '') || status, ',') FROM files",
            "SELECT count(*) || '/' || coalesce(sum(length(data)), 0) FROM file_chunks",
        ];
        let mut out = String::new();
        for q in QUERIES {
            let v: rusqlite::types::Value = self.conn.query_row(q, [], |r| r.get(0))?;
            out.push_str(&format!("{v:?}"));
            out.push('|');
        }
        Ok(out)
    }

    /// Highest HLC value ever stored; used to keep the clock monotonic across restarts.
    pub fn max_hlc(&self) -> Result<u64> {
        let v: Option<i64> = self.conn.query_row("SELECT max(hlc) FROM messages", [], |r| r.get(0))?;
        Ok(v.unwrap_or(0) as u64)
    }

    pub fn schema_version(&self) -> Result<u32> {
        Ok(self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// Flushes the WAL into the main file. Call before the app is suspended
    /// (important on iOS: holding file locks while suspended gets the app killed).
    pub fn checkpoint(&self) -> Result<()> {
        self.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        Ok(())
    }

    // ---------------- identity ----------------

    pub fn local_identity(&self) -> Result<Option<LocalIdentity>> {
        self.conn
            .query_row(
                "SELECT a.account_id, a.account_secret, d.device_id, d.device_secret, d.device_cert, d.name
                 FROM local_account a, local_device d",
                [],
                |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, Vec<u8>>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?
            .map(|(a, asec, d, dsec, cert, name)| {
                Ok(LocalIdentity {
                    account_id: id16(a)?,
                    account_secret: asec,
                    device_id: id16(d)?,
                    device_secret: dsec,
                    device_cert: cert,
                    device_name: name,
                })
            })
            .transpose()
    }

    pub fn init_identity(&mut self, id: &LocalIdentity, now_ms: u64) -> Result<()> {
        let tx = self.conn.savepoint()?;
        let exists: i64 = tx.query_row("SELECT count(*) FROM local_account", [], |r| r.get(0))?;
        if exists > 0 {
            return Err(StorageError::AlreadyInitialized);
        }
        tx.execute(
            "INSERT INTO local_account (id, account_id, account_secret, created_at_ms) VALUES (1, ?1, ?2, ?3)",
            params![&id.account_id[..], id.account_secret, now_ms as i64],
        )?;
        tx.execute(
            "INSERT INTO local_device (id, device_id, device_secret, device_cert, name) VALUES (1, ?1, ?2, ?3, ?4)",
            params![&id.device_id[..], id.device_secret, id.device_cert, id.device_name],
        )?;
        tx.commit()?;
        Ok(())
    }

    // ---------------- contacts ----------------

    /// Inserts the contact if unknown. Returns the stored name (existing name
    /// wins). If `name` is taken by another contact, a numeric suffix is added.
    pub fn ensure_contact(&mut self, account_id: &Id16, name: &str, now_ms: u64) -> Result<String> {
        let tx = self.conn.savepoint()?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT name FROM contacts WHERE account_id = ?1",
                [&account_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        let name = match existing {
            Some(n) => n,
            None => {
                let mut candidate = name.to_owned();
                let mut i = 2;
                while tx
                    .query_row("SELECT 1 FROM contacts WHERE name = ?1", [&candidate], |_| Ok(()))
                    .optional()?
                    .is_some()
                {
                    candidate = format!("{name}-{i}");
                    i += 1;
                }
                tx.execute(
                    "INSERT INTO contacts (account_id, name, verified, created_at_ms) VALUES (?1, ?2, 0, ?3)",
                    params![&account_id[..], candidate, now_ms as i64],
                )?;
                candidate
            }
        };
        tx.commit()?;
        Ok(name)
    }

    pub fn set_verified(&self, account_id: &Id16, verified: bool) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE contacts SET verified = ?2 WHERE account_id = ?1",
            params![&account_id[..], verified],
        )? == 1)
    }

    /// Deletes a contact with its devices, sessions, conversation and queued
    /// messages, and voids the invite tokens they redeemed (no coming back with them).
    pub fn remove_contact(&mut self, account_id: &Id16) -> Result<bool> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "DELETE FROM invite_tokens WHERE used_by_account = ?1 OR used_by_device IN
                (SELECT device_id FROM contact_devices WHERE account_id = ?1)",
            [&account_id[..]],
        )?;
        tx.execute(
            "DELETE FROM outbox WHERE target_device IN
                (SELECT device_id FROM contact_devices WHERE account_id = ?1)",
            [&account_id[..]],
        )?;
        // Their files, and the files of this conversation (ours included).
        tx.execute(
            "DELETE FROM files WHERE owner_account = ?1 OR EXISTS
                (SELECT 1 FROM messages m WHERE m.peer_account = ?1 AND m.kind = 2
                    AND m.sender_account = files.owner_account AND m.body = files.file_id)",
            [&account_id[..]],
        )?;
        tx.execute("DELETE FROM messages WHERE peer_account = ?1", [&account_id[..]])?;
        let n = tx.execute("DELETE FROM contacts WHERE account_id = ?1", [&account_id[..]])?;
        tx.commit()?;
        Ok(n == 1)
    }

    /// Inserts or updates a contact device.
    /// - keys / intro token: replaced when given (`Some`), kept otherwise;
    /// - address + mailboxes: replaced only if `dev.routes_version` is newer
    ///   (always on first insert), so a stale update never wins.
    ///
    /// Refuses (returns `false`) if the device id belongs to another account.
    pub fn upsert_contact_device(&mut self, account_id: &Id16, dev: &ContactDevice, now_ms: u64) -> Result<bool> {
        let tx = self.conn.savepoint()?;
        let existing: Option<(Vec<u8>, i64)> = tx
            .query_row(
                "SELECT account_id, routes_version FROM contact_devices WHERE device_id = ?1",
                [&dev.device_id[..]],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let routes_newer = match &existing {
            Some((acct, _)) if acct.as_slice() != account_id => return Ok(false),
            Some((_, v)) => dev.routes_version > *v as u64,
            None => true,
        };
        let opt = |k: &Option<[u8; 32]>| k.map(|k| k.to_vec());
        if existing.is_none() {
            tx.execute(
                "INSERT INTO contact_devices (device_id, account_id, device_cert, address, last_seen_ms,
                                              routes_version, olm_identity, olm_fallback, intro_token,
                                              bundle, send_intro)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    &dev.device_id[..],
                    &account_id[..],
                    dev.device_cert,
                    dev.address,
                    now_ms as i64,
                    dev.routes_version as i64,
                    opt(&dev.olm_identity),
                    opt(&dev.olm_fallback),
                    dev.intro_token.map(|t| t.to_vec()),
                    dev.bundle,
                    dev.send_intro,
                ],
            )?;
        } else {
            tx.execute(
                "UPDATE contact_devices SET
                    device_cert = ?2, last_seen_ms = ?3,
                    olm_identity = COALESCE(?4, olm_identity),
                    olm_fallback = COALESCE(?5, olm_fallback),
                    intro_token = COALESCE(?6, intro_token),
                    bundle = COALESCE(?7, bundle),
                    send_intro = send_intro OR ?8
                 WHERE device_id = ?1",
                params![
                    &dev.device_id[..],
                    dev.device_cert,
                    now_ms as i64,
                    opt(&dev.olm_identity),
                    opt(&dev.olm_fallback),
                    dev.intro_token.map(|t| t.to_vec()),
                    dev.bundle,
                    dev.send_intro,
                ],
            )?;
            if routes_newer {
                tx.execute(
                    "UPDATE contact_devices SET address = ?2, routes_version = ?3 WHERE device_id = ?1",
                    params![&dev.device_id[..], dev.address, dev.routes_version as i64],
                )?;
            }
        }
        if routes_newer {
            tx.execute(
                "DELETE FROM contact_mailboxes WHERE device_id = ?1",
                [&dev.device_id[..]],
            )?;
            for m in &dev.mailboxes {
                tx.execute(
                    "INSERT OR REPLACE INTO contact_mailboxes (device_id, relay_address, mailbox_id) VALUES (?1, ?2, ?3)",
                    params![&dev.device_id[..], m.relay_address, &m.mailbox_id[..]],
                )?;
            }
        }
        tx.commit()?;
        Ok(true)
    }

    /// A contact device and the account it belongs to.
    pub fn contact_device(&self, device_id: &Id16) -> Result<Option<(Id16, ContactDevice)>> {
        let account: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT account_id FROM contact_devices WHERE device_id = ?1",
                [&device_id[..]],
                |r| r.get(0),
            )
            .optional()?;
        let Some(account) = account else { return Ok(None) };
        let account = id16(account)?;
        let dev = self
            .load_contact_devices(&account)?
            .into_iter()
            .find(|d| d.device_id == *device_id)
            .ok_or(StorageError::Corrupt("contact device vanished"))?;
        Ok(Some((account, dev)))
    }

    fn load_contact_mailboxes(conn: &Connection, device_id: &Id16) -> Result<Vec<ContactMailbox>> {
        let mut stmt = conn.prepare(
            "SELECT relay_address, mailbox_id FROM contact_mailboxes WHERE device_id = ?1 ORDER BY relay_address",
        )?;
        let rows = stmt.query_map([&device_id[..]], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        rows.map(|row| {
            let (relay_address, id) = row?;
            Ok(ContactMailbox {
                relay_address,
                mailbox_id: id16(id)?,
            })
        })
        .collect()
    }

    // ---------------- own mailboxes ----------------

    /// Adds a mailbox on `relay_address` unless an active one exists there.
    /// Returns `true` if added.
    pub fn add_my_mailbox(&self, mb: &MyMailbox, now_ms: u64) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT INTO my_mailboxes (relay_address, mailbox_id, fetch_secret, added_at_ms)
             SELECT ?1, ?2, ?3, ?4
             WHERE NOT EXISTS (SELECT 1 FROM my_mailboxes WHERE relay_address = ?1 AND retired_at_ms IS NULL)",
            params![
                mb.relay_address,
                &mb.mailbox_id[..],
                &mb.fetch_secret[..],
                now_ms as i64
            ],
        )?;
        Ok(n == 1)
    }

    /// Stops using a relay (its active and retired mailboxes).
    pub fn remove_my_mailbox(&self, relay_address: &str) -> Result<bool> {
        Ok(self
            .conn
            .execute("DELETE FROM my_mailboxes WHERE relay_address = ?1", [relay_address])?
            > 0)
    }

    /// Retires every active mailbox and adds `fresh` ones in their place.
    pub fn rotate_my_mailboxes(&mut self, fresh: &[MyMailbox], now_ms: u64) -> Result<()> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "UPDATE my_mailboxes SET retired_at_ms = ?1 WHERE retired_at_ms IS NULL",
            [now_ms as i64],
        )?;
        for mb in fresh {
            tx.execute(
                "INSERT INTO my_mailboxes (relay_address, mailbox_id, fetch_secret, added_at_ms) VALUES (?1, ?2, ?3, ?4)",
                params![mb.relay_address, &mb.mailbox_id[..], &mb.fetch_secret[..], now_ms as i64],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Forgets one (retired) mailbox.
    pub fn delete_my_mailbox(&self, mailbox_id: &Id16) -> Result<()> {
        self.conn
            .execute("DELETE FROM my_mailboxes WHERE mailbox_id = ?1", [&mailbox_id[..]])?;
        Ok(())
    }

    /// All our mailboxes (active first, then retired ones still being drained).
    pub fn my_mailboxes(&self) -> Result<Vec<MyMailbox>> {
        let mut stmt = self.conn.prepare(
            "SELECT relay_address, mailbox_id, fetch_secret, retired_at_ms FROM my_mailboxes
             ORDER BY retired_at_ms IS NOT NULL, added_at_ms, relay_address",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Vec<u8>>(1)?,
                r.get::<_, Vec<u8>>(2)?,
                r.get::<_, Option<i64>>(3)?,
            ))
        })?;
        rows.map(|row| {
            let (relay_address, id, secret, retired) = row?;
            Ok(MyMailbox {
                relay_address,
                mailbox_id: id16(id)?,
                fetch_secret: secret.try_into().map_err(|_| StorageError::Corrupt("fetch secret"))?,
                retired_at_ms: retired.map(|v| v as u64),
            })
        })
        .collect()
    }

    fn load_contact_devices(&self, account_id: &Id16) -> Result<Vec<ContactDevice>> {
        let mut stmt = self.conn.prepare(
            "SELECT device_id, device_cert, address, routes_version, olm_identity, olm_fallback, intro_token,
                    bundle, send_intro
             FROM contact_devices WHERE account_id = ?1 ORDER BY device_id",
        )?;
        type Row = (
            Vec<u8>,
            Vec<u8>,
            Option<String>,
            i64,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            bool,
        );
        let rows = stmt.query_map([&account_id[..]], |r| -> rusqlite::Result<Row> {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?;
        rows.map(|row| {
            let (d, cert, address, version, ik, fb, token, bundle, send_intro) = row?;
            let device_id = id16(d)?;
            Ok(ContactDevice {
                device_id,
                device_cert: cert,
                address,
                mailboxes: Self::load_contact_mailboxes(&self.conn, &device_id)?,
                routes_version: version as u64,
                olm_identity: key32(ik)?,
                olm_fallback: key32(fb)?,
                intro_token: token.map(id16).transpose()?,
                bundle,
                send_intro,
            })
        })
        .collect()
    }

    fn contact_where(&self, clause: &str, param: &dyn rusqlite::ToSql) -> Result<Option<Contact>> {
        type Row = (Vec<u8>, String, bool, bool, Option<Vec<u8>>, i64);
        let row = self
            .conn
            .query_row(
                &format!(
                    "SELECT account_id, name, verified, is_self, device_list, device_list_version
                     FROM contacts WHERE {clause}"
                ),
                [param],
                |r| -> rusqlite::Result<Row> { Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)) },
            )
            .optional()?;
        let Some((a, name, verified, is_self, device_list, list_version)) = row else {
            return Ok(None);
        };
        let account_id = id16(a)?;
        let devices = self.load_contact_devices(&account_id)?;
        Ok(Some(Contact {
            account_id,
            name,
            verified,
            devices,
            is_self,
            device_list,
            device_list_version: list_version as u64,
        }))
    }

    /// A contact by name (never the hidden self row).
    pub fn contact_by_name(&self, name: &str) -> Result<Option<Contact>> {
        self.contact_where("name = ?1 AND is_self = 0", &name)
    }

    /// The contact row of an account; for our own account, the self row.
    pub fn contact_by_account(&self, account_id: &Id16) -> Result<Option<Contact>> {
        self.contact_where("account_id = ?1", &&account_id[..])
    }

    /// The hidden row holding our own other devices and our device list.
    pub fn self_contact(&self) -> Result<Option<Contact>> {
        self.contact_where("is_self = ?1", &true)
    }

    /// Creates the self row for `account_id` if missing.
    pub fn ensure_self(&mut self, account_id: &Id16, now_ms: u64) -> Result<()> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "INSERT OR IGNORE INTO contacts (account_id, name, verified, created_at_ms, is_self)
             VALUES (?1, ?2, 1, ?3, 1)",
            params![
                &account_id[..],
                format!("\u{1}self-{}", hex_id(account_id)),
                now_ms as i64
            ],
        )?;
        tx.execute(
            "UPDATE contacts SET is_self = 1 WHERE account_id = ?1",
            [&account_id[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Stores `list` (encoded, already verified by the caller) if `version` is
    /// newer than the stored one. Returns whether it was stored.
    pub fn set_device_list(&self, account_id: &Id16, version: u64, list: &[u8]) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE contacts SET device_list = ?2, device_list_version = ?3
             WHERE account_id = ?1 AND device_list_version < ?3",
            params![&account_id[..], list, version as i64],
        )? == 1)
    }

    /// Forgets devices (revoked): their sessions, routes and queued messages.
    pub fn remove_contact_devices(&mut self, device_ids: &[Id16]) -> Result<()> {
        let tx = self.conn.savepoint()?;
        for d in device_ids {
            tx.execute("DELETE FROM outbox WHERE target_device = ?1", [&d[..]])?;
            tx.execute("DELETE FROM contact_devices WHERE device_id = ?1", [&d[..]])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn set_send_intro(&self, device_id: &Id16, on: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE contact_devices SET send_intro = ?2 WHERE device_id = ?1",
            params![&device_id[..], on],
        )?;
        Ok(())
    }

    /// Whether some device still waits for our (re-)introduction.
    pub fn any_send_intro(&self) -> Result<bool> {
        Ok(self
            .conn
            .query_row("SELECT 1 FROM contact_devices WHERE send_intro = 1 LIMIT 1", [], |_| {
                Ok(())
            })
            .optional()?
            .is_some())
    }

    /// User-visible contacts (the self row is excluded).
    pub fn contacts(&self) -> Result<Vec<Contact>> {
        let mut stmt = self
            .conn
            .prepare("SELECT account_id FROM contacts WHERE is_self = 0 ORDER BY name")?;
        let ids: Vec<Vec<u8>> = stmt
            .query_map([], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        let mut out = Vec::with_capacity(ids.len());
        for a in ids {
            if let Some(c) = self.contact_by_account(&id16(a)?)? {
                out.push(c);
            }
        }
        Ok(out)
    }

    // ---------------- messages ----------------

    fn next_counter(tx: &Connection) -> Result<u64> {
        let c: i64 = tx.query_row(
            "UPDATE local_device SET send_counter = send_counter + 1 RETURNING send_counter",
            [],
            |r| r.get(0),
        )?;
        Ok(c as u64)
    }

    /// Stores an outgoing message and queues it for every target device, atomically.
    /// `counter` is assigned here; the returned message carries it.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_outgoing(
        &mut self,
        kind: MessageKind,
        message_id: Uuid,
        peer_account: &Id16,
        sender_account: &Id16,
        sender_device: &Id16,
        body: &[u8],
        now_ms: u64,
        hlc: u64,
        targets: &[Id16],
    ) -> Result<StoredMessage> {
        let tx = self.conn.savepoint()?;
        let counter = Self::next_counter(&tx)?;
        tx.execute(
            "INSERT INTO messages (message_id, peer_account, sender_account, sender_device, counter, outgoing,
                                   body, sent_at_ms, received_at_ms, state, hlc, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, 1, ?6, ?7, NULL, 0, ?8, ?9)",
            params![
                &message_id.as_bytes()[..],
                &peer_account[..],
                &sender_account[..],
                &sender_device[..],
                counter as i64,
                body,
                now_ms as i64,
                hlc as i64,
                kind as i64
            ],
        )?;
        for t in targets {
            let first = now_ms + self.send_delay.map_or(0, |d| d());
            tx.execute(
                "INSERT INTO outbox (message_id, target_device, attempts, next_attempt_ms) VALUES (?1, ?2, 0, ?3)",
                params![&message_id.as_bytes()[..], &t[..], first as i64],
            )?;
        }
        tx.commit()?;
        Ok(StoredMessage {
            message_id,
            peer_account: *peer_account,
            sender_account: *sender_account,
            sender_device: *sender_device,
            counter,
            outgoing: true,
            body: body.to_vec(),
            sent_at_ms: now_ms,
            received_at_ms: None,
            state: MessageState::Pending,
            hlc,
            kind,
        })
    }

    /// Stores a message received from another device (a contact's message, or
    /// a copy of what our own other device sent). Returns `false` if it was a duplicate.
    pub fn insert_incoming(&self, m: &StoredMessage, now_ms: u64) -> Result<bool> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO messages (message_id, peer_account, sender_account, sender_device, counter,
                                             outgoing, body, sent_at_ms, received_at_ms, state, hlc, kind)
             VALUES (?1, ?2, ?3, ?4, ?5, ?11, ?6, ?7, ?8, ?12, ?9, ?10)",
            params![
                &m.message_id.as_bytes()[..],
                &m.peer_account[..],
                &m.sender_account[..],
                &m.sender_device[..],
                m.counter as i64,
                m.body,
                m.sent_at_ms as i64,
                now_ms as i64,
                m.hlc as i64,
                m.kind as i64,
                m.outgoing,
                m.state as i64
            ],
        )?;
        Ok(n == 1)
    }

    /// Sender device of a message we already have (de-duplication before decrypting).
    pub fn message_sender(&self, message_id: &Uuid) -> Result<Option<Id16>> {
        self.conn
            .query_row(
                "SELECT sender_device FROM messages WHERE message_id = ?1",
                [&message_id.as_bytes()[..]],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?
            .map(id16)
            .transpose()
    }

    fn row_to_message(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawMessage> {
        Ok(RawMessage {
            message_id: r.get(0)?,
            peer_account: r.get(1)?,
            sender_account: r.get(2)?,
            sender_device: r.get(3)?,
            counter: r.get(4)?,
            outgoing: r.get(5)?,
            body: r.get(6)?,
            sent_at_ms: r.get(7)?,
            received_at_ms: r.get(8)?,
            state: r.get(9)?,
            hlc: r.get(10)?,
            kind: r.get(11)?,
        })
    }

    const MSG_COLS: &'static str = "m.message_id, m.peer_account, m.sender_account, m.sender_device, m.counter, \
         m.outgoing, m.body, m.sent_at_ms, m.received_at_ms, m.state, m.hlc, m.kind";

    /// Latest `limit` user-visible messages (text and files) of a conversation, oldest first.
    pub fn history(&self, peer_account: &Id16, limit: u32) -> Result<Vec<StoredMessage>> {
        let sql = format!(
            "SELECT * FROM (SELECT {} FROM messages m WHERE m.peer_account = ?1 AND m.kind IN (0, 2)
                            ORDER BY m.hlc DESC, m.message_id DESC LIMIT ?2)
             ORDER BY hlc ASC, message_id ASC",
            Self::MSG_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![&peer_account[..], limit], Self::row_to_message)?;
        rows.map(|r| r?.into_message()).collect()
    }

    // ---------------- files ----------------

    /// Records a file's description. Returns `false` (and changes nothing) if
    /// the file already has one.
    pub fn set_file_meta(&self, owner: &Id16, file_id: &Id16, meta: &FileMeta, now_ms: u64) -> Result<bool> {
        self.conn.execute(
            "INSERT OR IGNORE INTO files (owner_account, file_id, created_at_ms) VALUES (?1, ?2, ?3)",
            params![&owner[..], &file_id[..], now_ms as i64],
        )?;
        let n = self.conn.execute(
            "UPDATE files SET name = ?3, size = ?4, sha256 = ?5, chunks = ?6
             WHERE owner_account = ?1 AND file_id = ?2 AND name IS NULL",
            params![
                &owner[..],
                &file_id[..],
                meta.name,
                meta.size as i64,
                &meta.sha256[..],
                meta.chunks
            ],
        )?;
        if n == 1 {
            // Chunks that arrived first but lie beyond the file can never be used.
            self.conn.execute(
                "DELETE FROM file_chunks WHERE owner_account = ?1 AND file_id = ?2 AND idx >= ?3",
                params![&owner[..], &file_id[..], meta.chunks],
            )?;
        }
        Ok(n == 1)
    }

    /// Stores one chunk (a repeated chunk is ignored).
    pub fn put_file_chunk(&self, owner: &Id16, file_id: &Id16, idx: u32, data: &[u8], now_ms: u64) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO files (owner_account, file_id, created_at_ms) VALUES (?1, ?2, ?3)",
            params![&owner[..], &file_id[..], now_ms as i64],
        )?;
        self.conn.execute(
            "INSERT OR IGNORE INTO file_chunks (owner_account, file_id, idx, data) VALUES (?1, ?2, ?3, ?4)",
            params![&owner[..], &file_id[..], idx, data],
        )?;
        Ok(())
    }

    pub fn file(&self, owner: &Id16, file_id: &Id16) -> Result<Option<StoredFile>> {
        type Row = (Option<String>, Option<i64>, Option<Vec<u8>>, Option<u32>, i64, u32);
        let row: Option<Row> = self
            .conn
            .query_row(
                "SELECT name, size, sha256, chunks, status,
                        (SELECT count(*) FROM file_chunks c
                          WHERE c.owner_account = f.owner_account AND c.file_id = f.file_id)
                 FROM files f WHERE owner_account = ?1 AND file_id = ?2",
                params![&owner[..], &file_id[..]],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )
            .optional()?;
        let Some((name, size, sha256, chunks, status, received)) = row else {
            return Ok(None);
        };
        let meta = match (name, size, sha256, chunks) {
            (Some(name), Some(size), Some(sha256), Some(chunks)) => Some(FileMeta {
                name,
                size: size as u64,
                sha256: sha256.try_into().map_err(|_| StorageError::Corrupt("file hash"))?,
                chunks,
            }),
            _ => None,
        };
        Ok(Some(StoredFile {
            owner_account: *owner,
            file_id: *file_id,
            meta,
            status: FileStatus::from_i64(status)?,
            received,
        }))
    }

    /// Size of one stored chunk, if present (without loading it).
    pub fn file_chunk_len(&self, owner: &Id16, file_id: &Id16, idx: u32) -> Result<Option<u64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT length(data) FROM file_chunks WHERE owner_account = ?1 AND file_id = ?2 AND idx = ?3",
                params![&owner[..], &file_id[..], idx],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .map(|n| n as u64))
    }

    pub fn file_chunk(&self, owner: &Id16, file_id: &Id16, idx: u32) -> Result<Option<Vec<u8>>> {
        Ok(self
            .conn
            .query_row(
                "SELECT data FROM file_chunks WHERE owner_account = ?1 AND file_id = ?2 AND idx = ?3",
                params![&owner[..], &file_id[..], idx],
                |r| r.get(0),
            )
            .optional()?)
    }

    /// Every stored chunk of a file, concatenated in order.
    pub fn file_data(&self, owner: &Id16, file_id: &Id16) -> Result<Vec<u8>> {
        let mut stmt = self
            .conn
            .prepare("SELECT data FROM file_chunks WHERE owner_account = ?1 AND file_id = ?2 ORDER BY idx")?;
        let rows = stmt.query_map(params![&owner[..], &file_id[..]], |r| r.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.extend_from_slice(&r?);
        }
        Ok(out)
    }

    pub fn set_file_status(&self, owner: &Id16, file_id: &Id16, status: FileStatus) -> Result<()> {
        self.conn.execute(
            "UPDATE files SET status = ?3 WHERE owner_account = ?1 AND file_id = ?2",
            params![&owner[..], &file_id[..], status as i64],
        )?;
        Ok(())
    }

    /// The message that describes a file.
    pub fn file_message(&self, owner: &Id16, file_id: &Id16) -> Result<Option<StoredMessage>> {
        let sql = format!(
            "SELECT {} FROM messages m WHERE m.kind = 2 AND m.sender_account = ?1 AND m.body = ?2",
            Self::MSG_COLS
        );
        self.conn
            .query_row(&sql, params![&owner[..], &file_id[..]], Self::row_to_message)
            .optional()?
            .map(RawMessage::into_message)
            .transpose()
    }

    pub fn message(&self, message_id: &Uuid) -> Result<Option<StoredMessage>> {
        let sql = format!("SELECT {} FROM messages m WHERE m.message_id = ?1", Self::MSG_COLS);
        self.conn
            .query_row(&sql, [&message_id.as_bytes()[..]], Self::row_to_message)
            .optional()?
            .map(RawMessage::into_message)
            .transpose()
    }

    /// The file messages of a conversation (oldest first), each with its file.
    pub fn conversation_files(&self, peer_account: &Id16) -> Result<Vec<(StoredMessage, StoredFile)>> {
        let sql = format!(
            "SELECT {} FROM messages m WHERE m.peer_account = ?1 AND m.kind = 2 ORDER BY m.hlc, m.message_id",
            Self::MSG_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![&peer_account[..]], Self::row_to_message)?;
        let mut out = Vec::new();
        for r in rows {
            let m = r?.into_message()?;
            let Ok(file_id) = Id16::try_from(m.body.as_slice()) else {
                continue;
            };
            if let Some(f) = self.file(&m.sender_account, &file_id)? {
                out.push((m, f));
            }
        }
        Ok(out)
    }

    // ---------------- outbox ----------------

    /// Outbox entries whose retry time has come and whose device has a known
    /// address or mailbox, oldest first. Each device gets its messages in
    /// order: while an earlier one waits for its retry, the later ones wait
    /// too (a device about to be linked must get the `Link` before anything
    /// else of the account, or it refuses the rest for good).
    pub fn due_outbox(&self, now_ms: u64, limit: u32) -> Result<Vec<OutboxItem>> {
        let sql = format!(
            "SELECT {}, o.target_device, d.address, o.attempts, o.sealed, c.is_self, o.olm_inner
             FROM outbox o
             JOIN messages m ON m.message_id = o.message_id
             JOIN contact_devices d ON d.device_id = o.target_device
             JOIN contacts c ON c.account_id = d.account_id
             WHERE o.next_attempt_ms <= ?1
               AND (d.address IS NOT NULL
                    OR EXISTS (SELECT 1 FROM contact_mailboxes cm WHERE cm.device_id = o.target_device))
               -- In order per device: nothing overtakes an earlier message still waiting.
               AND NOT EXISTS (SELECT 1 FROM outbox o2 JOIN messages m2 ON m2.message_id = o2.message_id
                               WHERE o2.target_device = o.target_device
                                 AND m2.hlc < m.hlc
                                 AND o2.next_attempt_ms > ?1)
             ORDER BY m.hlc
             LIMIT ?2",
            Self::MSG_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![now_ms as i64, limit], |r| {
            Ok((
                Self::row_to_message(r)?,
                r.get::<_, Vec<u8>>(12)?,
                r.get::<_, Option<String>>(13)?,
                r.get::<_, u32>(14)?,
                r.get::<_, Option<Vec<u8>>>(15)?,
                r.get::<_, bool>(16)?,
                r.get::<_, Option<Vec<u8>>>(17)?,
            ))
        })?;
        rows.map(|row| {
            let (raw, target, address, attempts, sealed, own_device, olm_inner) = row?;
            let target_device = id16(target)?;
            Ok(OutboxItem {
                message: raw.into_message()?,
                target_device,
                address,
                mailboxes: Self::load_contact_mailboxes(&self.conn, &target_device)?,
                attempts,
                olm_inner,
                sealed,
                own_device,
            })
        })
        .collect()
    }

    pub fn mark_delivered(&mut self, message_id: &Uuid, target_device: &Id16) -> Result<()> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "DELETE FROM outbox WHERE message_id = ?1 AND target_device = ?2",
            params![&message_id.as_bytes()[..], &target_device[..]],
        )?;
        tx.execute(
            "UPDATE messages SET state = 1 WHERE message_id = ?1 AND state IN (0, 3)
               AND (EXISTS (SELECT 1 FROM contact_devices WHERE device_id = ?2 AND account_id = messages.peer_account)
                    OR messages.peer_account IN (SELECT group_id FROM groups))",
            params![&message_id.as_bytes()[..], &target_device[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The message for `target_device` now sits in a relay mailbox: stop retrying it.
    pub fn mark_relayed(&mut self, message_id: &Uuid, target_device: &Id16) -> Result<()> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "DELETE FROM outbox WHERE message_id = ?1 AND target_device = ?2",
            params![&message_id.as_bytes()[..], &target_device[..]],
        )?;
        tx.execute(
            "UPDATE messages SET state = 3 WHERE message_id = ?1 AND state = 0
               AND (EXISTS (SELECT 1 FROM contact_devices WHERE device_id = ?2 AND account_id = messages.peer_account)
                    OR messages.peer_account IN (SELECT group_id FROM groups))",
            params![&message_id.as_bytes()[..], &target_device[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Caches the Olm ciphertext of a (message, device) pair for retries.
    pub fn set_outbox_inner(&self, message_id: &Uuid, target_device: &Id16, olm_inner: &[u8]) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET olm_inner = ?3 WHERE message_id = ?1 AND target_device = ?2",
            params![&message_id.as_bytes()[..], &target_device[..], olm_inner],
        )?;
        Ok(())
    }

    /// The device refused the message for good: stop retrying. The message is
    /// `Failed` if no device has taken it.
    pub fn mark_rejected(&mut self, message_id: &Uuid, target_device: &Id16) -> Result<()> {
        let tx = self.conn.savepoint()?;
        tx.execute(
            "DELETE FROM outbox WHERE message_id = ?1 AND target_device = ?2",
            params![&message_id.as_bytes()[..], &target_device[..]],
        )?;
        tx.execute(
            "UPDATE messages SET state = 4 WHERE message_id = ?1 AND state = 0
               AND NOT EXISTS (SELECT 1 FROM outbox WHERE message_id = ?1)",
            [&message_id.as_bytes()[..]],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn mark_attempt_failed(&self, message_id: &Uuid, target_device: &Id16, next_attempt_ms: u64) -> Result<()> {
        self.conn.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_attempt_ms = ?3
             WHERE message_id = ?1 AND target_device = ?2",
            params![&message_id.as_bytes()[..], &target_device[..], next_attempt_ms as i64],
        )?;
        Ok(())
    }
}

struct RawMessage {
    message_id: Vec<u8>,
    peer_account: Vec<u8>,
    sender_account: Vec<u8>,
    sender_device: Vec<u8>,
    counter: i64,
    outgoing: bool,
    body: Vec<u8>,
    sent_at_ms: i64,
    received_at_ms: Option<i64>,
    state: i64,
    hlc: i64,
    kind: i64,
}

impl RawMessage {
    fn into_message(self) -> Result<StoredMessage> {
        Ok(StoredMessage {
            message_id: uuid_of(self.message_id)?,
            peer_account: id16(self.peer_account)?,
            sender_account: id16(self.sender_account)?,
            sender_device: id16(self.sender_device)?,
            counter: self.counter as u64,
            outgoing: self.outgoing,
            body: self.body,
            sent_at_ms: self.sent_at_ms as u64,
            received_at_ms: self.received_at_ms.map(|v| v as u64),
            state: MessageState::from_i64(self.state)?,
            hlc: self.hlc as u64,
            kind: MessageKind::from_i64(self.kind)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ident() -> LocalIdentity {
        LocalIdentity {
            account_id: [1; 16],
            account_secret: vec![9; 32],
            device_id: [2; 16],
            device_secret: vec![8; 32],
            device_cert: vec![7; 10],
            device_name: "test".into(),
        }
    }

    const K1: [u8; 32] = [1; 32];
    const K2: [u8; 32] = [2; 32];

    #[test]
    fn wrong_key_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            let mut s = Store::open(&path, DbKey::Raw(&K1)).unwrap();
            s.init_identity(&ident(), 0).unwrap();
        }
        assert!(matches!(Store::open(&path, DbKey::Raw(&K2)), Err(StorageError::BadKey)));
        let s = Store::open(&path, DbKey::Raw(&K1)).unwrap();
        assert_eq!(s.local_identity().unwrap().unwrap().device_name, "test");
        assert_eq!(s.schema_version().unwrap(), migrations::MIGRATIONS.len() as u32);
    }

    #[test]
    fn personas_are_kept_and_marked() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        assert!(!s.is_persona().unwrap());
        s.mark_persona().unwrap();
        assert!(s.is_persona().unwrap());
        let row = |id: u8, label: &str, t: u64| PersonaRow {
            persona_id: [id; 16],
            label: label.into(),
            db_key: Zeroizing::new([id; 32]),
            created_at_ms: t,
            account_id: [id + 100; 16],
            origin: id == 1,
            requested_by: (id == 2).then_some([7; 16]),
            removed: false,
        };
        s.add_persona(&row(1, "work", 5)).unwrap();
        s.add_persona(&row(2, "club", 9)).unwrap();
        assert!(s.add_persona(&row(3, "work", 10)).is_err(), "labels are unique");
        assert_eq!(s.personas().unwrap(), vec![row(1, "work", 5), row(2, "club", 9)]);
        assert!(s.set_persona_removed(&[2; 16]).unwrap());
        assert!(s.personas().unwrap()[1].removed);
        assert!(s.remove_persona(&[1; 16]).unwrap());
        assert!(!s.remove_persona(&[1; 16]).unwrap());
        assert_eq!(s.personas().unwrap()[0].persona_id, [2; 16]);
    }

    #[test]
    fn group_invites_count_accounts() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let g = GroupRow {
            group_id: [9; 16],
            state: 1,
            my_name: "ann".into(),
            inviter: None,
            transport: 1,
            direct: true,
        };
        s.add_group(&g, 0).unwrap();
        assert_eq!(s.group().unwrap(), Some(g));
        assert_eq!(s.next_group_seq(&[9; 16]).unwrap(), 1);
        assert_eq!(s.next_group_seq(&[9; 16]).unwrap(), 2);
        // Numbers from a device: 5, then 8 (6 and 7 missing), then 6 arrives late.
        let dev = [4; 16];
        s.observe_group_seq(&[9; 16], &dev, 5, 0, 100).unwrap();
        s.observe_group_seq(&[9; 16], &dev, 8, 10, 100).unwrap();
        s.observe_group_seq(&[9; 16], &dev, 6, 20, 100).unwrap();
        assert!(s.take_group_missing(&[9; 16], 5).unwrap().is_empty(), "not old enough");
        assert_eq!(s.take_group_missing(&[9; 16], 100).unwrap(), vec![(dev, 1)]);
        assert!(s.take_group_missing(&[9; 16], 100).unwrap().is_empty(), "reported once");
        s.add_group_invite(&[1; 16], &[9; 16], 2, 1_000, true, 0).unwrap();
        assert_eq!(s.redeem_group_invite(&[1; 16], &[5; 16], 10).unwrap(), Some(true));
        assert_eq!(
            s.redeem_group_invite(&[1; 16], &[5; 16], 10).unwrap(),
            Some(true),
            "same account again"
        );
        assert_eq!(s.redeem_group_invite(&[1; 16], &[6; 16], 10).unwrap(), Some(true));
        assert_eq!(s.redeem_group_invite(&[1; 16], &[7; 16], 10).unwrap(), None, "used up");
        assert_eq!(
            s.redeem_group_invite(&[1; 16], &[5; 16], 1_000).unwrap(),
            None,
            "expired"
        );
        assert_eq!(s.redeem_group_invite(&[2; 16], &[5; 16], 10).unwrap(), None, "unknown");
        assert_eq!(s.group_invitee(&[9; 16], &[6; 16]).unwrap(), Some(true));
        assert_eq!(s.group_invitee(&[9; 16], &[7; 16]).unwrap(), None);
    }

    #[test]
    fn send_delay_postpones_the_first_attempt() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let (peer, peer_dev) = ([5u8; 16], [6u8; 16]);
        s.ensure_contact(&peer, "bob", 0).unwrap();
        s.upsert_contact_device(
            &peer,
            &ContactDevice {
                device_id: peer_dev,
                device_cert: vec![1],
                address: Some("h:1".into()),
                ..Default::default()
            },
            0,
        )
        .unwrap();
        s.set_send_delay(Some(|| 7_000));
        let id = Uuid::new_v4();
        s.insert_outgoing(
            MessageKind::Text,
            id,
            &peer,
            &[1; 16],
            &[2; 16],
            b"x",
            1_000,
            1,
            &[peer_dev],
        )
        .unwrap();
        assert!(s.due_outbox(7_999, 10).unwrap().is_empty());
        assert_eq!(s.due_outbox(8_000, 10).unwrap().len(), 1);
    }

    #[test]
    fn rekey_and_legacy_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            let mut s = Store::open(&path, DbKey::LegacyPassphrase("pw")).unwrap();
            s.init_identity(&ident(), 0).unwrap();
            s.rekey(&K1).unwrap();
        }
        assert!(Store::open(&path, DbKey::LegacyPassphrase("pw")).is_err());
        {
            let s = Store::open(&path, DbKey::Raw(&K1)).unwrap();
            s.rekey(&K2).unwrap();
        }
        assert!(Store::open(&path, DbKey::Raw(&K1)).is_err());
        let s = Store::open(&path, DbKey::Raw(&K2)).unwrap();
        assert!(s.local_identity().unwrap().is_some());
    }

    #[test]
    fn outbox_lifecycle() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        let me = ident();
        s.init_identity(&me, 0).unwrap();
        assert!(matches!(s.init_identity(&me, 0), Err(StorageError::AlreadyInitialized)));

        let peer = [5u8; 16];
        let peer_dev = [6u8; 16];
        assert_eq!(s.ensure_contact(&peer, "bob", 0).unwrap(), "bob");
        assert_eq!(s.ensure_contact(&peer, "other", 0).unwrap(), "bob");
        s.upsert_contact_device(
            &peer,
            &ContactDevice {
                device_id: peer_dev,
                device_cert: vec![1],
                address: Some("h:1".into()),
                ..Default::default()
            },
            0,
        )
        .unwrap();

        let id = Uuid::new_v4();
        let m = s
            .insert_outgoing(
                MessageKind::Text,
                id,
                &peer,
                &me.account_id,
                &me.device_id,
                b"hi",
                100,
                100 << 16,
                &[peer_dev],
            )
            .unwrap();
        assert_eq!(m.counter, 1);

        let due = s.due_outbox(100, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].address.as_deref(), Some("h:1"));

        s.mark_attempt_failed(&id, &peer_dev, 500).unwrap();
        assert!(s.due_outbox(100, 10).unwrap().is_empty());
        assert_eq!(s.due_outbox(500, 10).unwrap()[0].attempts, 1);

        s.mark_delivered(&id, &peer_dev).unwrap();
        assert!(s.due_outbox(1000, 10).unwrap().is_empty());

        // Per device in order: a later message waits while an earlier one does.
        let (first, second) = (Uuid::new_v4(), Uuid::new_v4());
        for (id, hlc) in [(first, 200 << 16), (second, 201 << 16)] {
            s.insert_outgoing(
                MessageKind::Text,
                id,
                &peer,
                &me.account_id,
                &me.device_id,
                b"x",
                200,
                hlc,
                &[peer_dev],
            )
            .unwrap();
        }
        s.mark_attempt_failed(&first, &peer_dev, 900).unwrap();
        assert!(
            s.due_outbox(300, 10).unwrap().is_empty(),
            "the second does not overtake"
        );
        let due: Vec<Uuid> = s
            .due_outbox(900, 10)
            .unwrap()
            .iter()
            .map(|i| i.message.message_id)
            .collect();
        assert_eq!(due, [first, second]);
        assert_eq!(s.history(&peer, 10).unwrap()[0].state, MessageState::Delivered);
    }

    #[test]
    fn mailbox_only_device_is_due_and_relayed() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        let me = ident();
        s.init_identity(&me, 0).unwrap();
        let (peer, dev) = ([5u8; 16], [6u8; 16]);
        s.ensure_contact(&peer, "carol", 0).unwrap();
        let mb = ContactMailbox {
            relay_address: "relay:1".into(),
            mailbox_id: [9; 16],
        };
        let mut cd = ContactDevice {
            device_id: dev,
            device_cert: vec![1],
            mailboxes: vec![mb.clone()],
            ..Default::default()
        };
        s.upsert_contact_device(&peer, &cd, 0).unwrap();
        assert_eq!(
            s.contact_by_name("carol").unwrap().unwrap().devices[0].mailboxes,
            vec![mb.clone()]
        );

        let id = Uuid::new_v4();
        s.insert_outgoing(
            MessageKind::Text,
            id,
            &peer,
            &me.account_id,
            &me.device_id,
            b"x",
            1,
            1,
            &[dev],
        )
        .unwrap();
        let due = s.due_outbox(1, 10).unwrap();
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].address, None);
        assert_eq!(due[0].mailboxes, vec![mb]);

        s.mark_relayed(&id, &dev).unwrap();
        assert!(s.due_outbox(1, 10).unwrap().is_empty());
        assert_eq!(s.history(&peer, 1).unwrap()[0].state, MessageState::Relayed);

        // A newer routes version replaces the mailbox list (not merged)...
        cd.mailboxes.clear();
        cd.routes_version = 5;
        s.upsert_contact_device(&peer, &cd, 0).unwrap();
        assert!(
            s.contact_by_name("carol").unwrap().unwrap().devices[0]
                .mailboxes
                .is_empty()
        );
    }

    #[test]
    fn service_key_is_created_once() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let a = s.service_key(|| [7; 32]).unwrap();
        let b = s.service_key(|| [8; 32]).unwrap();
        assert_eq!(*a, [7; 32]);
        assert_eq!(*a, *b);
    }

    #[test]
    fn my_mailboxes_crud() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        let mb = MyMailbox {
            relay_address: "relay:1".into(),
            mailbox_id: [1; 16],
            fetch_secret: [2; 32],
            retired_at_ms: None,
        };
        assert!(s.add_my_mailbox(&mb, 0).unwrap());
        assert!(!s.add_my_mailbox(&mb, 0).unwrap());
        assert_eq!(s.my_mailboxes().unwrap(), vec![mb.clone()]);

        // Rotation: the old mailbox is retired (still listed), the new one is active.
        let fresh = MyMailbox {
            mailbox_id: [3; 16],
            fetch_secret: [4; 32],
            ..mb.clone()
        };
        s.rotate_my_mailboxes(std::slice::from_ref(&fresh), 5).unwrap();
        let all = s.my_mailboxes().unwrap();
        assert_eq!((all[0].mailbox_id, all[0].retired_at_ms), ([3; 16], None));
        assert_eq!((all[1].mailbox_id, all[1].retired_at_ms), ([1; 16], Some(5)));
        s.delete_my_mailbox(&[1; 16]).unwrap();
        assert_eq!(s.my_mailboxes().unwrap(), vec![fresh]);

        assert!(s.remove_my_mailbox("relay:1").unwrap());
        assert!(s.my_mailboxes().unwrap().is_empty());
    }

    #[test]
    fn incoming_dedup() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let peer = [5u8; 16];
        s.ensure_contact(&peer, "bob", 0).unwrap();
        let m = StoredMessage {
            message_id: Uuid::new_v4(),
            peer_account: peer,
            sender_account: peer,
            sender_device: [6; 16],
            counter: 1,
            outgoing: false,
            body: b"yo".to_vec(),
            sent_at_ms: 10,
            received_at_ms: None,
            state: MessageState::Received,
            hlc: 10 << 16,
            kind: MessageKind::Text,
        };
        assert!(s.insert_incoming(&m, 20).unwrap());
        assert_eq!(s.max_hlc().unwrap(), 10 << 16);
        assert!(!s.insert_incoming(&m, 30).unwrap());
        assert_eq!(s.history(&peer, 10).unwrap().len(), 1);
    }

    #[test]
    fn stale_routes_are_ignored_and_keys_kept() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let (peer, dev) = ([5u8; 16], [6u8; 16]);
        s.ensure_contact(&peer, "bob", 0).unwrap();
        let mut cd = ContactDevice {
            device_id: dev,
            device_cert: vec![1],
            address: Some("new:1".into()),
            routes_version: 10,
            olm_identity: Some([3; 32]),
            olm_fallback: Some([4; 32]),
            ..Default::default()
        };
        assert!(s.upsert_contact_device(&peer, &cd, 0).unwrap());
        cd.address = Some("old:1".into());
        cd.routes_version = 9;
        cd.olm_identity = None;
        s.upsert_contact_device(&peer, &cd, 0).unwrap();
        let (acct, got) = s.contact_device(&dev).unwrap().unwrap();
        assert_eq!(acct, peer);
        assert_eq!(got.address.as_deref(), Some("new:1"));
        assert_eq!(got.olm_identity, Some([3; 32]), "None keeps the stored key");
        // The same device id can't be claimed by another account.
        s.ensure_contact(&[7; 16], "eve", 0).unwrap();
        assert!(!s.upsert_contact_device(&[7; 16], &cd, 0).unwrap());
    }

    #[test]
    fn invite_tokens_are_single_account_and_expire() {
        let s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        let t = [1u8; 16];
        s.add_invite_token(&t, 0, 100).unwrap();
        assert!(s.redeem_invite_token(&t, &[2; 16], 10).unwrap());
        assert!(
            s.redeem_invite_token(&t, &[2; 16], 20).unwrap(),
            "same account (any of its devices) may retry"
        );
        assert!(
            !s.redeem_invite_token(&t, &[3; 16], 20).unwrap(),
            "other account may not"
        );
        let t2 = [9u8; 16];
        s.add_invite_token(&t2, 0, 100).unwrap();
        assert!(!s.redeem_invite_token(&t2, &[2; 16], 100).unwrap(), "expired");
        assert!(!s.redeem_invite_token(&[8; 16], &[2; 16], 0).unwrap(), "unknown");
    }

    #[test]
    fn atomic_rolls_back_nested_writes() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let r: std::result::Result<(), StorageError> = s.atomic(|s| {
            s.ensure_contact(&[5; 16], "bob", 0)?; // itself a savepoint
            Err(StorageError::Corrupt("boom"))
        });
        assert!(r.is_err());
        assert!(s.contacts().unwrap().is_empty());
        s.atomic(|s| s.ensure_contact(&[5; 16], "bob", 0).map(|_| ())).unwrap();
        assert_eq!(s.contacts().unwrap().len(), 1);
        // Name clash gets a suffix.
        assert_eq!(s.ensure_contact(&[6; 16], "bob", 0).unwrap(), "bob-2");
    }

    #[test]
    fn remove_contact_voids_its_invite_token() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        s.init_identity(&ident(), 0).unwrap();
        let (peer, dev, t) = ([5u8; 16], [6u8; 16], [1u8; 16]);
        s.add_invite_token(&t, 0, 1000).unwrap();
        assert!(s.redeem_invite_token(&t, &peer, 1).unwrap());
        s.ensure_contact(&peer, "bob", 0).unwrap();
        s.upsert_contact_device(
            &peer,
            &ContactDevice {
                device_id: dev,
                ..Default::default()
            },
            0,
        )
        .unwrap();
        s.save_olm_session(&dev, "s1", "{}", 1).unwrap();
        assert!(s.remove_contact(&peer).unwrap());
        assert!(s.contact_device(&dev).unwrap().is_none());
        assert!(s.olm_sessions(&dev).unwrap().is_empty());
        assert!(!s.redeem_invite_token(&t, &peer, 2).unwrap());
    }

    #[test]
    fn self_row_is_hidden_and_sync_copies_do_not_mark_delivery() {
        let mut s = Store::open_in_memory(DbKey::Raw(&K1)).unwrap();
        let me = ident();
        s.init_identity(&me, 0).unwrap();
        s.ensure_self(&me.account_id, 0).unwrap();
        let (peer, peer_dev, my_other) = ([5u8; 16], [6u8; 16], [7u8; 16]);
        s.ensure_contact(&peer, "bob", 0).unwrap();
        let dev = |id| ContactDevice {
            device_id: id,
            mailboxes: vec![ContactMailbox {
                relay_address: "r:1".into(),
                mailbox_id: [1; 16],
            }],
            ..Default::default()
        };
        s.upsert_contact_device(&peer, &dev(peer_dev), 0).unwrap();
        s.upsert_contact_device(&me.account_id, &dev(my_other), 0).unwrap();
        assert_eq!(s.contacts().unwrap().len(), 1, "self row is hidden");
        assert!(s.self_contact().unwrap().unwrap().is_self);
        assert!(s.contact_by_account(&me.account_id).unwrap().unwrap().is_self);

        let id = Uuid::new_v4();
        s.insert_outgoing(
            MessageKind::Text,
            id,
            &peer,
            &me.account_id,
            &me.device_id,
            b"hi",
            1,
            1,
            &[peer_dev, my_other],
        )
        .unwrap();
        let due = s.due_outbox(10, 10).unwrap();
        assert_eq!(due.iter().filter(|i| i.own_device).count(), 1);
        s.mark_delivered(&id, &my_other).unwrap();
        assert_eq!(s.history(&peer, 10).unwrap()[0].state, MessageState::Pending);
        s.mark_delivered(&id, &peer_dev).unwrap();
        assert_eq!(s.history(&peer, 10).unwrap()[0].state, MessageState::Delivered);

        // Device lists only move forward; revoked devices are forgotten.
        assert!(s.set_device_list(&peer, 2, b"v2").unwrap());
        assert!(!s.set_device_list(&peer, 1, b"v1").unwrap());
        s.remove_contact_devices(&[peer_dev]).unwrap();
        assert!(s.contact_device(&peer_dev).unwrap().is_none());
    }
}
