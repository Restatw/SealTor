//! What the API returns and pushes. Plain data, serializable as JSON, with no
//! binary ids: everything a front end shows, nothing it does not need.

use sealtor_core::{Contact, Event, MessageKind, MessageState, Mode, StoredMessage};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use uuid::Uuid;

/// This device and its account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Info {
    pub device_name: String,
    /// Hex.
    pub device_id: String,
    /// Hex.
    pub account_id: String,
    /// Holds the account key (can link and revoke devices).
    pub primary: bool,
    pub mode: Mode,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInfo {
    pub name: String,
    /// Hex.
    pub account_id: String,
    pub verified: bool,
    /// Blocked on this device.
    #[serde(default)]
    pub blocked: bool,
    pub device_list_version: u64,
    pub devices: Vec<ContactDeviceInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactDeviceInfo {
    /// Hex.
    pub device_id: String,
    /// Direct address, if the device is reachable that way.
    pub address: Option<String>,
    /// Relays holding a mailbox for it.
    pub relays: Vec<String>,
}

impl From<Contact> for ContactInfo {
    fn from(c: Contact) -> Self {
        Self {
            name: c.name,
            account_id: hex::encode(c.account_id),
            verified: c.verified,
            blocked: false,
            device_list_version: c.device_list_version,
            devices: c
                .devices
                .into_iter()
                .map(|d| ContactDeviceInfo {
                    device_id: hex::encode(d.device_id),
                    address: d.address,
                    relays: d.mailboxes.into_iter().map(|m| m.relay_address).collect(),
                })
                .collect(),
        }
    }
}

/// One message of a conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageInfo {
    pub message_id: Uuid,
    pub outgoing: bool,
    /// Text (lossy UTF-8). For a file message, see [`crate::Api::files`].
    pub body: String,
    pub sent_at_ms: u64,
    pub state: MessageState,
    pub kind: MessageKind,
    /// In a group: the sender's name (`None` for our own messages).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

impl From<StoredMessage> for MessageInfo {
    fn from(m: StoredMessage) -> Self {
        Self {
            message_id: m.message_id,
            outgoing: m.outgoing,
            body: match m.kind {
                MessageKind::Text => String::from_utf8_lossy(&m.body).into_owned(),
                _ => String::new(),
            },
            sent_at_ms: m.sent_at_ms,
            state: m.state,
            kind: m.kind,
            from: None,
        }
    }
}

/// A file's name and contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileData {
    pub name: String,
    #[serde(with = "crate::b64")]
    pub data: Vec<u8>,
}

/// Everything a front end reacts to: the core's events plus the network
/// start-up that whoever owns the core drives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppEvent {
    Core(Event),
    /// Tor bootstrap progress (percent, what it is doing).
    TorProgress {
        pct: u8,
        what: String,
    },
    TorReady,
    /// The relay given at start-up now holds a mailbox for us.
    MailboxCreated {
        relay: String,
    },
    /// Networking is up.
    Started,
    /// Networking could not start.
    NetFailed(String),
}

/// A relay to use, with the access code of a private one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayChoice {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// An event and the account it belongs to: a persona's id, or `None` for
/// the main account (and the network as a whole).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tagged {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub persona: Option<String>,
    pub event: AppEvent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TorState {
    /// Not used (TCP transport) or not started yet.
    #[default]
    Off,
    Starting {
        pct: u8,
        what: String,
    },
    Ready,
    Failed(String),
}

/// The network state so far, for a front end that attaches late and missed
/// the events that built it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetStatus {
    pub tor: TorState,
    pub started: bool,
    /// Our inbound address, once listening.
    pub listening: Option<String>,
    /// Relay → last known reachability.
    pub relays: BTreeMap<String, bool>,
    /// Why networking failed to start, if it did.
    pub error: Option<String>,
}

impl NetStatus {
    /// Folds one event into the state.
    pub fn apply(&mut self, ev: &AppEvent) {
        match ev {
            AppEvent::TorProgress { pct, what } => {
                self.tor = TorState::Starting {
                    pct: *pct,
                    what: what.clone(),
                }
            }
            AppEvent::TorReady => self.tor = TorState::Ready,
            AppEvent::Started => {
                self.started = true;
                self.error = None;
            }
            AppEvent::NetFailed(e) => {
                if matches!(self.tor, TorState::Starting { .. }) {
                    self.tor = TorState::Failed(e.clone());
                }
                self.error = Some(e.clone());
            }
            AppEvent::Core(Event::Listening { address }) => self.listening = Some(address.clone()),
            AppEvent::Core(Event::RelayStatus { relay, reachable }) => {
                self.relays.insert(relay.clone(), *reachable);
            }
            AppEvent::Core(_) | AppEvent::MailboxCreated { .. } => {}
        }
    }
}
