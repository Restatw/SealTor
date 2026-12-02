//! SealTor wire protocol.
//!
//! Every connection carries a sequence of [`Frame`]s, each encoded as
//! `u32 big-endian length || postcard(Frame)`. The first frame on a
//! client↔client connection must be [`Frame::Hello`].
//!
//! Every message is an Olm ciphertext ([`Sealed`]) wrapped in a padded
//! sealed-sender *envelope* addressed to one device (see
//! `sealtor_crypto::sealed`), identically over a direct connection or through
//! a relay mailbox. Nothing is visible outside the envelope: not the sender,
//! not the message id, only the size bucket.

pub mod limit;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

/// Bump on any incompatible change to [`Frame`].
pub const PROTOCOL_VERSION: u16 = 6;

/// Hard upper bound on a single frame, protects against memory exhaustion.
pub const MAX_FRAME_LEN: u32 = 256 * 1024;

/// 16-byte identifier derived from an account root public key.
pub type AccountId = [u8; 16];
/// 16-byte identifier derived from a device public key.
pub type DeviceId = [u8; 16];
/// Opaque mailbox identifier on a relay (random, unlinkable to identities).
/// Public: shared with contacts so they can deposit messages.
pub type MailboxId = [u8; 16];
/// Secret that lets the owner fetch/ack a mailbox. Never leaves the owning device
/// except to the relay itself.
pub type FetchSecret = [u8; 32];

/// `mailbox_id = SHA-256("sealtor-mailbox-v1" || secret)[..16]`.
/// Knowing the id (to deposit) does not let anyone fetch.
pub fn mailbox_id_for(secret: &FetchSecret) -> MailboxId {
    use sha2::{Digest, Sha256};
    let h = Sha256::new()
        .chain_update(b"sealtor-mailbox-v1")
        .chain_update(secret)
        .finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

/// Maximum items returned by one `MailboxFetch`.
pub const MAX_FETCH_ITEMS: u32 = 100;

/// Maximum total blob bytes in one `MailboxItems` reply (at least one item is
/// always returned), so the reply fits in [`MAX_FRAME_LEN`] with room for the
/// encoding overhead.
pub const MAX_FETCH_BYTES: usize = 192 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Frame {
    /// First frame from the connecting side. Carries no identity: each
    /// message authenticates itself by decrypting.
    Hello {
        version: u16,
    },
    /// A sealed-sender envelope around one [`Sealed`] message for the receiving device.
    Envelope {
        envelope: Vec<u8>,
    },
    /// Receiver confirms it durably stored the message.
    Ack {
        message_id: Uuid,
    },
    /// Receiver will never accept this message (unknown sender, bad ciphertext...).
    /// The sender stops retrying it.
    Reject {
        message_id: Uuid,
        reason: String,
    },
    /// Protocol-level refusal; the connection is closed afterwards.
    Error {
        reason: String,
    },

    // ---- relay mailbox ----
    /// Deposit an envelope (anyone who knows the mailbox id, into a mailbox its
    /// owner has registered by fetching; rate limited per mailbox).
    MailboxPut {
        mailbox_id: MailboxId,
        blob: Vec<u8>,
    },
    MailboxPutOk,
    /// Read (without deleting) up to `max` oldest items. Owner only.
    /// Also registers the mailbox (or renews its lease): deposits into
    /// mailboxes nobody fetches are refused.
    MailboxFetch {
        secret: FetchSecret,
        max: u32,
    },
    MailboxItems {
        items: Vec<MailboxItem>,
    },
    /// Delete every item with `seq <= up_to_seq`, after the owner stored them durably.
    MailboxAck {
        secret: FetchSecret,
        up_to_seq: u64,
    },
    MailboxAckOk,
    /// Owner gives up a mailbox (after rotating to a new one): the relay drops
    /// it and its items, later deposits fail with "unknown mailbox".
    MailboxClose {
        secret: FetchSecret,
    },
    MailboxClosed,
    /// The access code of a private relay, before opening a new mailbox on
    /// it. A wrong code gets [`ACCESS_REFUSED`] and the connection closes; an
    /// open relay accepts any.
    Access {
        code: AccessCode,
    },
    AccessOk,
}

/// A private relay's access code: 128 random bits, so it cannot be guessed.
pub type AccessCode = [u8; 16];

/// The reason a private relay gives for a missing or wrong access code.
pub const ACCESS_REFUSED: &str = "access code required or wrong";

const ACCESS_PREFIX: &str = "sealtor-relay-code1:";

/// An access code as people copy it.
pub fn access_code_text(code: &AccessCode) -> String {
    let hex: String = code.iter().map(|b| format!("{b:02x}")).collect();
    format!("{ACCESS_PREFIX}{hex}")
}

/// Reads an access code (with or without its prefix, spaces ignored).
pub fn parse_access_code(text: &str) -> Option<AccessCode> {
    let t: String = text.split_whitespace().collect();
    let hex = t.strip_prefix(ACCESS_PREFIX).unwrap_or(&t);
    if hex.len() != 32 {
        return None;
    }
    let mut code = [0u8; 16];
    for (i, b) in code.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(code)
}

/// Compares two access codes in constant time.
pub fn same_code(a: &AccessCode, b: &AccessCode) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxItem {
    /// Relay-assigned, strictly increasing across the whole relay.
    pub seq: u64,
    pub blob: Vec<u8>,
}

/// An Olm-encrypted message for one device: the content of an envelope
/// (`postcard(Sealed)`, then sealed to the recipient device).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sealed {
    /// Random, unique; used for de-duplication and acks. Repeated inside the
    /// ciphertext so it cannot be swapped.
    pub message_id: Uuid,
    pub sender_device: DeviceId,
    pub recipient_device: DeviceId,
    /// Olm message type: 0 = pre-key (opens a session), 1 = normal.
    pub kind: u8,
    pub ciphertext: Vec<u8>,
}

/// How to reach a device. Sent only inside encrypted payloads (and invites).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routes {
    /// Increases with every change; receivers ignore anything not newer.
    pub version: u64,
    /// Direct address (onion), `None` for mobile devices or when withheld.
    pub address: Option<String>,
    /// `(relay address, mailbox id)` pairs.
    pub mailboxes: Vec<(String, MailboxId)>,
}

#[derive(Debug, thiserror::Error)]
pub enum CodecError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("frame too large: {0} bytes")]
    TooLarge(u32),
    #[error("decode: {0}")]
    Decode(#[from] postcard::Error),
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>, CodecError> {
    Ok(postcard::to_stdvec(frame)?)
}

pub fn decode(bytes: &[u8]) -> Result<Frame, CodecError> {
    Ok(postcard::from_bytes(bytes)?)
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> Result<(), CodecError> {
    let bytes = encode(frame)?;
    let len = u32::try_from(bytes.len()).map_err(|_| CodecError::TooLarge(u32::MAX))?;
    if len > MAX_FRAME_LEN {
        return Err(CodecError::TooLarge(len));
    }
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

/// Reads one frame. Returns `Ok(None)` on clean EOF before a length prefix.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Frame>, CodecError> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(CodecError::TooLarge(len));
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).await?;
    Ok(Some(decode(&buf)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailbox_id_is_derived_and_distinct() {
        let a = mailbox_id_for(&[1; 32]);
        assert_eq!(a, mailbox_id_for(&[1; 32]));
        assert_ne!(a, mailbox_id_for(&[2; 32]));
    }

    #[tokio::test]
    async fn roundtrip_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        let frame = Frame::Envelope {
            envelope: b"opaque".to_vec(),
        };
        write_frame(&mut a, &frame).await.unwrap();
        drop(a);
        assert_eq!(read_frame(&mut b).await.unwrap(), Some(frame));
        assert_eq!(read_frame(&mut b).await.unwrap(), None);
    }

    #[test]
    fn a_full_fetch_reply_fits_in_a_frame() {
        // Largest envelopes (64 KiB), as many as the byte budget allows.
        let blob = vec![0xff; 64 * 1024];
        let n = MAX_FETCH_BYTES / blob.len();
        let items = (0..n)
            .map(|i| MailboxItem {
                seq: u64::MAX - i as u64,
                blob: blob.clone(),
            })
            .collect();
        let len = encode(&Frame::MailboxItems { items }).unwrap().len();
        assert!(len <= MAX_FRAME_LEN as usize, "{len}");
    }

    #[tokio::test]
    async fn rejects_oversized_length() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&(MAX_FRAME_LEN + 1).to_be_bytes()).await.unwrap();
        assert!(matches!(read_frame(&mut b).await, Err(CodecError::TooLarge(_))));
    }
}
