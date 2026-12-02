//! The client API: what a SealTor front end can ask of an account, and the
//! events it gets back.
//!
//! [`Api`] is implemented twice: by [`Local`], which owns a
//! [`sealtor_core::Core`] in this process, and by [`RemoteClient`], which
//! talks to `sealtor daemon` through its local endpoint ([`ipc`], protocol in
//! [`wire`]). A front end written against [`Api`] works the same either way.
//!
//! An [`Accounts`] holds the main account and its personas (docs/GROUPS.md
//! §3): [`Profiles`] in this process, [`RemoteClient`] through the daemon.

pub mod ipc;
mod local;
mod profiles;
mod remote;
mod server;
mod types;
pub mod wire;

pub use local::Local;
pub use profiles::Profiles;
pub use remote::RemoteClient;
pub use sealtor_core::{
    FastOption, FastOverride, FastSession, FastSettings, FastState, FileInfo, FileStatus, GroupAction, GroupInfo,
    GroupState, GroupTransport, MemberInfo, MessageKind, MessageState, Mode, MotionRequest, MotionView, OwnDevice,
    PersonaInfo, ProposalInfo, group::Change as GroupChange, group::Policy as GroupPolicy,
};
pub use server::serve;
pub use types::{
    AppEvent, ContactDeviceInfo, ContactInfo, FileData, Info, MessageInfo, NetStatus, RelayChoice, Tagged, TorState,
};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;
use zeroize::Zeroizing;

/// A failed call, with the reason as a sentence for the user.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[error("{message}")]
pub struct ApiError {
    pub message: String,
}

impl ApiError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl From<sealtor_core::CoreError> for ApiError {
    fn from(e: sealtor_core::CoreError) -> Self {
        Self::new(e.to_string())
    }
}

impl From<std::io::Error> for ApiError {
    fn from(e: std::io::Error) -> Self {
        Self::new(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, ApiError>;

/// Everything a front end can do with the account. Starting and stopping the
/// network, creating the account and changing its passphrase stay with
/// whoever owns the core.
#[async_trait]
pub trait Api: Send + Sync {
    async fn info(&self) -> Result<Info>;
    async fn net_status(&self) -> Result<NetStatus>;

    async fn contacts(&self) -> Result<Vec<ContactInfo>>;
    /// Newest `limit` messages with `contact`, oldest first.
    async fn history(&self, contact: &str, limit: u32) -> Result<Vec<MessageInfo>>;
    async fn files(&self, contact: &str) -> Result<Vec<FileInfo>>;
    async fn file_data(&self, message_id: Uuid) -> Result<FileData>;
    async fn send(&self, contact: &str, text: &str) -> Result<Uuid>;
    async fn send_file(&self, contact: &str, name: &str, data: Vec<u8>) -> Result<FileInfo>;

    async fn invite(&self) -> Result<String>;
    /// Returns the name the contact was stored under.
    async fn add_contact(&self, invite: &str, name: &str) -> Result<String>;
    async fn safety_number(&self, contact: &str) -> Result<String>;
    async fn set_verified(&self, contact: &str, verified: bool) -> Result<()>;
    /// Blocks (or unblocks) a contact or group member on this device. Returns its name.
    async fn set_blocked(&self, contact: &str, blocked: bool) -> Result<String>;
    async fn remove_contact(&self, contact: &str) -> Result<()>;

    async fn devices(&self) -> Result<Vec<OwnDevice>>;
    async fn link_code(&self) -> Result<String>;
    /// Returns the linked device's name.
    async fn link_device(&self, code: &str) -> Result<String>;
    /// Returns the revoked device's name.
    async fn revoke_device(&self, device: &str) -> Result<String>;
    async fn recovery_phrase(&self) -> Result<Zeroizing<String>>;
    async fn promote_to_primary(&self, phrase: &str) -> Result<()>;

    async fn relays(&self) -> Result<Vec<String>>;
    /// `false` if the relay was already in use. A private relay needs its
    /// access code, which is checked right away.
    async fn add_relay(&self, address: &str, code: Option<String>) -> Result<bool>;
    /// A new access code for a private relay that refused ours.
    async fn set_relay_code(&self, address: &str, code: &str) -> Result<()>;
    /// Private relays that refused our access code (or want one).
    async fn refused_relays(&self) -> Result<Vec<String>>;
    /// `false` if the relay was not in use.
    async fn remove_relay(&self, address: &str) -> Result<bool>;
    async fn rotate_routes(&self) -> Result<()>;
    /// One round of collecting mail; returns how many new messages arrived.
    async fn fetch_once(&self, timeout: Duration) -> Result<usize>;

    /// Fast path (docs/FAST_PATH.md): the global settings.
    async fn fast_settings(&self) -> Result<FastSettings>;
    /// The master switch (`option: None`) or one option, globally.
    async fn set_fast(&self, option: Option<FastOption>, on: bool) -> Result<()>;
    async fn contact_fast(&self, contact: &str) -> Result<Vec<(FastOption, FastOverride)>>;
    /// `On` only within the global settings.
    async fn set_contact_fast(&self, contact: &str, option: FastOption, value: FastOverride) -> Result<()>;
    /// Offers a fast path; the outcome arrives as an event.
    async fn fast_connect(&self, contact: &str) -> Result<()>;
    async fn fast_sessions(&self) -> Result<Vec<FastSession>>;

    /// Groups (docs/GROUPS.md); a persona has at most one.
    async fn group_info(&self) -> Result<Option<GroupInfo>>;
    async fn create_group(&self, name: &str, my_name: &str, transport: GroupTransport) -> Result<GroupInfo>;
    /// A persona's group is on screen: fetch often for a few minutes. Call it
    /// again every minute or two while it stays there.
    async fn focus(&self) -> Result<()>;
    /// Admins: an invite for up to `max_uses` people, valid 7 days.
    async fn group_invite(&self, max_uses: u8, manual: bool) -> Result<String>;
    /// Returns the group's name; [`sealtor_core::Event::GroupJoined`] follows.
    async fn join_group(&self, code: &str, my_name: &str) -> Result<String>;
    async fn group_send(&self, text: &str) -> Result<Uuid>;
    /// Newest `limit` group messages, oldest first, with the senders' names.
    async fn group_history(&self, limit: u32) -> Result<Vec<MessageInfo>>;
    async fn group_admin(&self, action: GroupAction) -> Result<Vec<GroupChange>>;
    async fn group_leave(&self) -> Result<()>;
    /// Our own onion service in a group with direct connections.
    async fn group_set_direct(&self, on: bool) -> Result<()>;
    /// Sends members of this group (`names`, or everyone) an invite to
    /// another group. Returns how many.
    async fn group_offer(&self, code: &str, names: Vec<String>) -> Result<usize>;
    /// A file for every member (up to the group's limit).
    async fn group_send_file(&self, name: &str, data: Vec<u8>) -> Result<FileInfo>;
    async fn group_files(&self) -> Result<Vec<FileInfo>>;
    /// Votes (docs/GROUPS.md §6). Proposing votes yes on it.
    async fn group_propose(&self, motion: MotionRequest) -> Result<ProposalInfo>;
    /// Yes, or a veto. `id` may be a prefix of the proposal's id.
    async fn group_vote(&self, id: &str, veto: bool) -> Result<ProposalInfo>;
    /// Newest first.
    async fn group_proposals(&self) -> Result<Vec<ProposalInfo>>;
}

/// The main account and its personas.
#[async_trait]
pub trait Accounts: Send + Sync {
    /// The main account's personas, oldest first.
    async fn personas(&self) -> Result<Vec<PersonaInfo>>;
    /// Creates a persona and opens it (and starts it, if the network is up),
    /// with mailboxes on `relays`, or on the main account's relays if `None`.
    async fn create_persona(&self, label: &str, relays: Option<Vec<RelayChoice>>) -> Result<PersonaInfo>;
    /// Closes a persona and deletes it with everything in it. `persona` is
    /// its id or label.
    async fn delete_persona(&self, persona: &str) -> Result<PersonaInfo>;
    /// The main account (`None`) or a persona (its id or label).
    fn account(&self, persona: Option<&str>) -> Result<std::sync::Arc<dyn Api>>;
}

/// Bytes as standard base64 in JSON.
pub(crate) mod b64 {
    use base64::Engine;
    use base64::engine::general_purpose::STANDARD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(data: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(data))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        STANDARD.decode(s.as_bytes()).map_err(serde::de::Error::custom)
    }
}
