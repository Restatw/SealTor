//! What is inside a [`sealtor_proto::Sealed`] ciphertext.

use crate::fast::FastOption;
use sealtor_crypto::{DeviceBundle, DeviceCert, DeviceList};
use sealtor_proto::{AccountId, Routes};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Payload {
    /// Must equal the `Sealed` header's id (binds the header to the ciphertext).
    pub message_id: Uuid,
    pub sender_account: AccountId,
    /// Monotonic per sending device.
    pub counter: u64,
    /// Sender wall clock in unix ms (display only).
    pub sent_at_ms: u64,
    /// Sender's hybrid logical clock (conversation order).
    pub hlc: u64,
    /// Present until the session is confirmed (the peer has replied), or when
    /// the peer needs our keys again, so whichever of our messages arrives
    /// first introduces us.
    pub intro: Option<Intro>,
    pub content: Content,
}

/// "Who I am and how to reach me", for a device that may not know us yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Intro {
    pub bundle: DeviceBundle,
    /// The account's current device list; must contain `bundle`'s device.
    pub list: DeviceList,
    /// One-time token from the recipient's invite, if we were invited.
    pub token: Option<[u8; 16]>,
    pub routes: Routes,
}

/// Everything another device needs to talk to one device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DeviceInfo {
    pub bundle: DeviceBundle,
    pub routes: Routes,
    /// Their invite token, while our account has not been accepted yet.
    pub intro_token: Option<[u8; 16]>,
}

/// A contact as one of our devices knows it (sent to our other devices).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ContactSync {
    pub account: AccountId,
    pub name: String,
    pub verified: bool,
    pub list: Option<DeviceList>,
    pub devices: Vec<DeviceInfo>,
}

/// Primary device → new device: "you are now a device of this account".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Link {
    /// From the new device's link code: proves the primary saw it.
    pub token: [u8; 16],
    /// The new device's cert, signed by the account key.
    pub cert: DeviceCert,
    pub list: DeviceList,
    /// The account's other devices (besides the sender, who introduces itself).
    pub devices: Vec<DeviceInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Content {
    Text(String),
    /// Our current routes (sent on change, and as the contact request).
    Routes(Routes),
    /// Our account's devices changed (link / revoke).
    DeviceList(DeviceList),
    // ---- between devices of the same account only ----
    /// Copy of a message one of our devices sent to `peer`.
    SentText {
        peer: AccountId,
        text: String,
    },
    Contact(ContactSync),
    ContactRemoved(AccountId),
    Link(Link),
    // ---- files (new variants go last: earlier ones keep their encoding) ----
    /// A file for the recipient; its data follows (or precedes) in `FileChunk`s.
    File(FileOffer),
    /// Copy of a file one of our devices sent to `peer` (own devices only).
    SentFile {
        peer: AccountId,
        file: FileOffer,
    },
    /// One piece of a file of the sender's account: bytes
    /// `[index * CHUNK_SIZE, ..)` of it.
    FileChunk {
        file_id: [u8; 16],
        index: u32,
        data: Vec<u8>,
    },
    // ---- fast path (docs/FAST_PATH.md), contacts only ----
    /// "Connect to me over QUIC": our certificate and addresses.
    FastOffer(FastOffer),
    /// Reply to one offer: our certificate and addresses, or a decline.
    FastAnswer(FastAnswer),
    // Indexes 14–29 were the persona and group messages of 0.3.x. They are
    // held by these placeholders, so that what an older client sends can
    // never decode as a newer message; they are always refused.
    Removed14,
    Removed15,
    Removed16,
    Removed17,
    Removed18,
    Removed19,
    Removed20,
    Removed21,
    Removed22,
    Removed23,
    Removed24,
    Removed25,
    Removed26,
    Removed27,
    Removed28,
    Removed29,
    // ---- sequence numbers (PROTOCOL.md §8) ----
    /// What we received from the recipient device, and how far we sent.
    SeqState(SeqState),
}

impl Content {
    /// One of the placeholders for removed messages.
    pub(crate) fn removed(&self) -> bool {
        matches!(
            self,
            Self::Removed14
                | Self::Removed15
                | Self::Removed16
                | Self::Removed17
                | Self::Removed18
                | Self::Removed19
                | Self::Removed20
                | Self::Removed21
                | Self::Removed22
                | Self::Removed23
                | Self::Removed24
                | Self::Removed25
                | Self::Removed26
                | Self::Removed27
                | Self::Removed28
                | Self::Removed29
        )
    }

    /// Carries a sequence number (PROTOCOL.md §8.1).
    pub(crate) fn sequenced(&self) -> bool {
        matches!(
            self,
            Self::Text(_) | Self::SentText { .. } | Self::File(_) | Self::SentFile { .. } | Self::FileChunk { .. }
        )
    }
}

/// PROTOCOL.md §8.3. Ranges are inclusive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SeqState {
    /// Every seq up to this one arrived (0: none).
    pub received: u64,
    /// The highest seq that arrived.
    pub seen: u64,
    /// Ranges above `received` known to be missing.
    pub missing: Vec<(u64, u64)>,
    /// The highest seq we sent the recipient.
    pub sent: u64,
    /// Ranges the recipient asked for that we can no longer send.
    pub gone: Vec<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FastCandidate {
    pub path: FastOption,
    /// `ip:port`.
    pub addr: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FastOffer {
    /// Random; the answer quotes it.
    pub session: [u8; 16],
    /// SHA-256 of the offering endpoint's certificate (pinned by the answerer).
    pub cert: [u8; 32],
    /// Only for paths the offering side allows with this contact.
    pub candidates: Vec<FastCandidate>,
    pub expires_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FastAnswer {
    pub session: [u8; 16],
    /// `None`: declined (no path both sides allow).
    pub cert: Option<[u8; 32]>,
    /// Only for paths both sides allow.
    pub candidates: Vec<FastCandidate>,
}

/// Describes a file. Chunks are matched to it by the sender's account and `file_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct FileOffer {
    /// Random, chosen by the sending device.
    pub file_id: [u8; 16],
    pub name: String,
    pub size: u64,
    /// SHA-256 of the whole file, checked once every chunk is here.
    pub sha256: [u8; 32],
    /// `size` split into chunks of `CHUNK_SIZE` bytes (the last may be shorter).
    pub chunks: u32,
}
