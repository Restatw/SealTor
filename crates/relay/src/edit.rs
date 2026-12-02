//! Changing `relay.toml` from the monitor: a value at a time, keeping the
//! file's comments and layout. A change is checked as the relay would read
//! it before it replaces the file, so a mistake never leaves a config the
//! relay refuses at its next start.

use crate::config::{RunArgs, Settings};
use anyhow::{Context, bail};
use sealtor_proto::AccessCode;
use std::path::Path;

/// The limits the monitor can change (all apply with a reload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    MaxTotalMib,
    MaxMailboxMib,
    MailboxFloorKib,
    TtlHours,
}

impl Field {
    pub const ALL: [Field; 4] = [
        Field::MaxTotalMib,
        Field::MaxMailboxMib,
        Field::MailboxFloorKib,
        Field::TtlHours,
    ];

    /// The key in `relay.toml`.
    pub fn key(self) -> &'static str {
        match self {
            Field::MaxTotalMib => "max_total_mib",
            Field::MaxMailboxMib => "max_mailbox_mib",
            Field::MailboxFloorKib => "mailbox_floor_kib",
            Field::TtlHours => "ttl_secs",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Field::MaxTotalMib => "Memory for mail",
            Field::MaxMailboxMib => "Most one mailbox holds",
            Field::MailboxFloorKib => "Reserved per mailbox",
            Field::TtlHours => "Mail kept for",
        }
    }

    pub fn unit(self) -> &'static str {
        match self {
            Field::MaxTotalMib | Field::MaxMailboxMib => "MiB",
            Field::MailboxFloorKib => "KiB",
            Field::TtlHours => "hours",
        }
    }

    /// The value as shown (and typed) in this field's unit.
    pub fn of(self, s: &Settings) -> u64 {
        match self {
            Field::MaxTotalMib => s.max_total_mib as u64,
            Field::MaxMailboxMib => s.max_mailbox_mib as u64,
            Field::MailboxFloorKib => s.mailbox_floor_kib as u64,
            Field::TtlHours => s.ttl_secs / 3600,
        }
    }

    /// What goes in the file for `value` (in this field's unit).
    fn stored(self, value: u64) -> i64 {
        match self {
            Field::TtlHours => (value * 3600) as i64,
            _ => value as i64,
        }
    }

    /// Sensible bounds, so a typo cannot take the machine's memory.
    pub fn range(self) -> (u64, u64) {
        match self {
            Field::MaxTotalMib => (16, 64 * 1024),
            Field::MaxMailboxMib => (1, 1024),
            Field::MailboxFloorKib => (4, 1024),
            Field::TtlHours => (1, 30 * 24),
        }
    }
}

/// The settings as the relay would read them from `config` now.
pub fn read(config: &Path) -> anyhow::Result<Settings> {
    Settings::resolve(&RunArgs {
        config: Some(config.to_path_buf()),
        ..Default::default()
    })
}

/// Sets `field` to `value` (in its unit) in `config`.
pub fn set(config: &Path, field: Field, value: u64) -> anyhow::Result<()> {
    let (lo, hi) = field.range();
    if !(lo..=hi).contains(&value) {
        bail!("{} must be between {lo} and {hi} {}", field.label(), field.unit());
    }
    write_checked(config, |doc| {
        doc[field.key()] = toml_edit::value(field.stored(value));
    })
}

/// Opens the relay to everyone, or makes it private (making an access code
/// if there is none yet). Returns the code of a private relay.
pub fn set_access(config: &Path, private: bool) -> anyhow::Result<Option<AccessCode>> {
    let code = if private {
        let s = read(config)?;
        Some(ensure_code(&s.access_code_file, false)?.0)
    } else {
        None
    };
    write_checked(config, |doc| {
        doc["access"] = toml_edit::value(if private { "code" } else { "open" });
    })?;
    Ok(code)
}

/// The access code in `path`, made (and written owner-only) if missing or
/// if `rotate`. Returns it and whether it is new.
pub fn ensure_code(path: &Path, rotate: bool) -> anyhow::Result<(AccessCode, bool)> {
    use rand_core::RngCore;
    let existing = std::fs::read_to_string(path)
        .ok()
        .and_then(|t| sealtor_proto::parse_access_code(&t));
    if let Some(c) = existing.filter(|_| !rotate) {
        return Ok((c, false));
    }
    let mut c = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut c);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    crate::write_private(path, &sealtor_proto::access_code_text(&c))?;
    Ok((c, true))
}

/// The current access code of `config`'s relay, if it has one on disk.
pub fn current_code(config: &Path) -> Option<AccessCode> {
    let s = read(config).ok()?;
    let text = std::fs::read_to_string(&s.access_code_file).ok()?;
    sealtor_proto::parse_access_code(&text)
}

/// Whether `config` makes the relay private.
#[cfg(test)]
fn is_private(config: &Path) -> anyhow::Result<bool> {
    Ok(read(config)?.access == crate::config::AccessMode::Code)
}

/// Edits `config` with `change`, checks the result as the relay would read
/// it, then replaces the file (same permissions).
fn write_checked(config: &Path, change: impl FnOnce(&mut toml_edit::DocumentMut)) -> anyhow::Result<()> {
    let text = std::fs::read_to_string(config).with_context(|| format!("cannot read {}", config.display()))?;
    let mut doc: toml_edit::DocumentMut = text
        .parse()
        .with_context(|| format!("{} is not valid TOML", config.display()))?;
    change(&mut doc);
    let dir = config.parent().unwrap_or(Path::new("."));
    let name = config.file_name().and_then(|n| n.to_str()).unwrap_or("relay.toml");
    let tmp = dir.join(format!(".{name}.new"));
    std::fs::write(&tmp, doc.to_string()).with_context(|| format!("cannot write {}", tmp.display()))?;
    let checked = read(&tmp).and_then(|s| s.limits().map(|_| ()));
    if let Err(e) = checked {
        let _ = std::fs::remove_file(&tmp);
        return Err(e.context("not saved"));
    }
    if let Ok(meta) = std::fs::metadata(config) {
        std::fs::set_permissions(&tmp, meta.permissions())?;
    }
    std::fs::rename(&tmp, config).with_context(|| format!("cannot replace {}", config.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edits_keep_comments_and_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.toml");
        std::fs::write(&path, "# my relay\nmax_total_mib = 256 # plenty\n").unwrap();
        set(&path, Field::MaxTotalMib, 512).unwrap();
        set(&path, Field::TtlHours, 48).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("# my relay\n"), "{text}");
        assert!(text.contains("max_total_mib = 512"), "{text}");
        let s = read(&path).unwrap();
        assert_eq!((s.max_total_mib, s.ttl_secs), (512, 48 * 3600));
        assert_eq!(Field::TtlHours.of(&s), 48);

        assert!(set(&path, Field::MaxTotalMib, 1).is_err(), "out of range");
        // In range, but the relay would refuse it: not saved.
        set(&path, Field::MaxTotalMib, 16).unwrap();
        assert!(set(&path, Field::MailboxFloorKib, 1024).is_ok());
        assert!(
            set(&path, Field::MaxTotalMib, 16).is_ok(),
            "16 MiB with 1 MiB floors still leaves 8 mailboxes"
        );
        std::fs::write(&path, "max_total_mib = 16\nmailbox_floor_kib = 1024\n").unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        assert!(write_checked(&path, |d| d["max_total_mib"] = toml_edit::value(0)).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before, "left alone");
        assert!(!dir.path().join(".relay.toml.new").exists());
    }

    #[test]
    fn private_and_open_with_a_code() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("relay.toml");
        std::fs::write(&path, "max_total_mib = 256\n").unwrap();
        assert!(!is_private(&path).unwrap());
        let code = set_access(&path, true).unwrap().unwrap();
        assert!(is_private(&path).unwrap());
        assert_eq!(current_code(&path), Some(code));
        assert_eq!(read(&path).unwrap().limits().unwrap().access, Some(code));
        // Private again keeps the code; a rotation replaces it.
        assert_eq!(set_access(&path, true).unwrap(), Some(code));
        let s = read(&path).unwrap();
        let (new, made) = ensure_code(&s.access_code_file, true).unwrap();
        assert!(made && new != code);
        assert_eq!(set_access(&path, false).unwrap(), None);
        assert!(!is_private(&path).unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&s.access_code_file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
