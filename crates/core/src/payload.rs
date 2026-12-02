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
    // ---- personas (docs/GROUPS.md §3), between devices of a main account only ----
    /// "Add this persona too": sent by the device that created it.
    PersonaAdd {
        persona_id: [u8; 16],
        /// The persona's account, which the new copy will be linked into.
        account: AccountId,
        label: String,
    },
    /// The answer to `PersonaAdd`: a link code for the creator to enter.
    PersonaLinkCode {
        persona_id: [u8; 16],
        code: String,
    },
    /// The persona was deleted: delete it here too.
    PersonaRemoved {
        persona_id: [u8; 16],
    },
    /// Sent by a newly linked device: "add your personas here too".
    PersonaHello,
    // ---- groups (docs/GROUPS.md §4), between persona accounts only ----
    /// A new roster version.
    GroupRoster(crate::group::Roster),
    /// "Send me the roster versions after this one."
    GroupRosterRequest {
        group_id: [u8; 16],
        from_version: u64,
    },
    /// A newcomer's request, right after redeeming a group invite.
    GroupJoin {
        group_id: [u8; 16],
        name: String,
    },
    /// Admin → newcomer: the current roster and the members' devices (in parts).
    GroupWelcome {
        roster: crate::group::Roster,
        cards: Vec<Card>,
    },
    /// Admin → members: the devices of new members.
    GroupCards {
        group_id: [u8; 16],
        cards: Vec<Card>,
    },
    /// The first message between two members, to open their session.
    GroupHello {
        group_id: [u8; 16],
    },
    /// A message to the group.
    GroupText {
        group_id: [u8; 16],
        roster: crate::group::RosterRef,
        /// The sending device's message number in this group (gap detection).
        seq: u64,
        text: String,
    },
    /// A member leaves (signed, so an admin can drop it from the roster).
    GroupLeave(crate::group::Leave),
    /// A proposal to change the group (docs/GROUPS.md §6).
    GroupProposal(crate::vote::Proposal),
    /// A yes vote or a veto on a proposal.
    GroupBallot(crate::vote::Ballot),
    /// A member starts a new group and invites us (docs/GROUPS.md §7.3).
    GroupOffer {
        group_id: [u8; 16],
        name: String,
        code: String,
    },
    /// A file for the group; its chunks are ordinary `FileChunk`s.
    GroupFile {
        group_id: [u8; 16],
        roster: crate::group::RosterRef,
        seq: u64,
        file: FileOffer,
    },
}

/// A member's devices, for other members to reach it: its signed device
/// list and each device's signed bundle and routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Card {
    pub list: DeviceList,
    pub devices: Vec<DeviceInfo>,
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
