//! File transfer.
//!
//! A file travels as ordinary messages, so it gets everything a text message
//! gets: Olm encryption, sealed-sender envelopes, direct delivery or relay
//! mailboxes, retries and de-duplication.
//! - `FileChunk` messages carry the data, [`CHUNK_SIZE`] bytes each (every
//!   chunk fills the largest envelope size, so only the chunk count shows);
//! - one `File` message describes it (name, size, SHA-256, chunk count) and is
//!   what the conversation shows. It is queued after the chunks, but may
//!   arrive before or between them.
//!
//! The receiver stores chunks as they come, keyed by the sender's account and
//! the file id, and checks the hash once the description and every chunk are
//! here. Files stay inside the encrypted database until the user saves one.

use crate::payload::FileOffer;
use sealtor_proto::AccountId;
use sealtor_storage::{FileMeta, FileStatus, StorageError, Store};
use sha2::{Digest, Sha256};

/// Data bytes per chunk. With the message around it this fits the largest
/// envelope (64 KiB), leaving room for an introduction.
pub const CHUNK_SIZE: usize = 48 * 1024;

/// Largest file that can be sent.
pub const MAX_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Longest file name, in bytes.
pub const MAX_NAME_BYTES: usize = 255;

pub(crate) const MAX_CHUNKS: u32 = MAX_FILE_BYTES.div_ceil(CHUNK_SIZE) as u32;

pub(crate) fn chunk_count(size: u64) -> u32 {
    size.div_ceil(CHUNK_SIZE as u64) as u32
}

/// Length of chunk `index` of a file of `size` bytes.
pub(crate) fn chunk_len(size: u64, index: u32) -> u64 {
    let start = index as u64 * CHUNK_SIZE as u64;
    size.saturating_sub(start).min(CHUNK_SIZE as u64)
}

pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// A name safe to show and to save under: the last path component, without
/// control characters, at most [`MAX_NAME_BYTES`]; `"file"` if nothing is left.
pub fn clean_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut out = String::new();
    for c in base.chars().filter(|c| !c.is_control()) {
        if out.len() + c.len_utf8() > MAX_NAME_BYTES {
            break;
        }
        out.push(c);
    }
    let out = out.trim().trim_start_matches('.').trim().to_owned();
    if out.is_empty() { "file".into() } else { out }
}

/// Whether a received description is acceptable.
pub(crate) fn valid_offer(o: &FileOffer) -> bool {
    o.size <= MAX_FILE_BYTES as u64 && o.chunks == chunk_count(o.size) && clean_name(&o.name) == o.name
}

pub(crate) fn meta_of(o: &FileOffer) -> FileMeta {
    FileMeta {
        name: o.name.clone(),
        size: o.size,
        sha256: o.sha256,
        chunks: o.chunks,
    }
}

/// Whether a received chunk fits the file as far as we know it (its
/// description, if here already).
pub(crate) fn valid_chunk(
    s: &Store,
    owner: &AccountId,
    file_id: &[u8; 16],
    index: u32,
    data: &[u8],
) -> Result<bool, StorageError> {
    if data.is_empty() || data.len() > CHUNK_SIZE || index >= MAX_CHUNKS {
        return Ok(false);
    }
    Ok(match s.file(owner, file_id)?.and_then(|f| f.meta) {
        Some(m) => index < m.chunks && data.len() as u64 == chunk_len(m.size, index),
        None => true,
    })
}

/// Once the description and every chunk are here, checks the hash and records
/// the outcome. Returns the new status if the file was just finished.
pub(crate) fn try_complete(
    s: &Store,
    owner: &AccountId,
    file_id: &[u8; 16],
) -> Result<Option<FileStatus>, StorageError> {
    let Some(f) = s.file(owner, file_id)? else {
        return Ok(None);
    };
    let Some(meta) = f.meta else { return Ok(None) };
    if f.status != FileStatus::Incomplete || f.received < meta.chunks {
        return Ok(None);
    }
    let data = s.file_data(owner, file_id)?;
    let status = if data.len() as u64 == meta.size && sha256(&data) == meta.sha256 {
        FileStatus::Complete
    } else {
        FileStatus::Corrupt
    };
    s.set_file_status(owner, file_id, status)?;
    Ok(Some(status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_cleaned() {
        assert_eq!(clean_name("photo.jpg"), "photo.jpg");
        assert_eq!(clean_name("/etc/passwd"), "passwd");
        assert_eq!(clean_name("..\\..\\boot.ini"), "boot.ini");
        assert_eq!(clean_name("../"), "file");
        assert_eq!(clean_name(".hidden"), "hidden");
        assert_eq!(clean_name("a\u{0}b\nc"), "abc");
        assert_eq!(clean_name("  報告.pdf "), "報告.pdf");
        assert_eq!(clean_name(&"長".repeat(200)).len(), 255);
    }

    #[test]
    fn chunking() {
        let c = CHUNK_SIZE as u64;
        assert_eq!(chunk_count(0), 0);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(c), 1);
        assert_eq!(chunk_count(c + 1), 2);
        assert_eq!(chunk_len(c + 1, 0), c);
        assert_eq!(chunk_len(c + 1, 1), 1);
        assert_eq!(chunk_len(c + 1, 2), 0);
        assert_eq!(MAX_CHUNKS, chunk_count(MAX_FILE_BYTES as u64));
    }
}
