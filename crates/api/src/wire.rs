//! The daemon protocol: one JSON object per line, in both directions.
//!
//! ```text
//! server → {"hello":{"version":3,"app":"sealtor 0.3.0"}}          once, first
//! client → {"id":1,"req":{"send":{"contact":"bob","text":"hi"}}}
//! server → {"reply":{"id":1,"ok":"3f0c…"}}                          or {"reply":{"id":1,"err":"unknown contact: bob"}}
//! server → {"event":{"core":{"message_received":{…}}}}              any time
//! ```
//!
//! Requests without arguments are plain strings: `{"id":2,"req":"contacts"}`.
//! Replies may come back in any order; match them by `id`. Bytes (file
//! contents) are base64.

use crate::{Api, ApiError, AppEvent, DeliverySetting, FastOption, FastOverride};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};
use uuid::Uuid;

/// Bumped on incompatible changes; a client refuses any other version.
/// 3: personas and groups removed (events are no longer tagged).
pub const PROTOCOL_VERSION: u32 = 3;

/// Longest line either side accepts: a 16 MiB file in base64 plus room.
pub const MAX_LINE: usize = 24 * 1024 * 1024;

/// One call of [`Api`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Request {
    Info,
    NetStatus,
    Contacts,
    History {
        contact: String,
        limit: u32,
    },
    Files {
        contact: String,
    },
    FileData {
        message_id: Uuid,
    },
    Send {
        contact: String,
        text: String,
    },
    SendFile {
        contact: String,
        name: String,
        #[serde(with = "crate::b64")]
        data: Vec<u8>,
    },
    Invite,
    AddContact {
        invite: String,
        name: String,
    },
    SafetyNumber {
        contact: String,
    },
    SetVerified {
        contact: String,
        verified: bool,
    },
    RemoveContact {
        contact: String,
    },
    SetBlocked {
        contact: String,
        blocked: bool,
    },
    Devices,
    LinkCode,
    LinkDevice {
        code: String,
    },
    RevokeDevice {
        device: String,
    },
    RecoveryPhrase,
    PromoteToPrimary {
        phrase: String,
    },
    Relays,
    AddRelay {
        address: String,
        /// A private relay's access code.
        #[serde(default)]
        code: Option<String>,
    },
    SetRelayCode {
        address: String,
        code: String,
    },
    RefusedRelays,
    RemoveRelay {
        address: String,
    },
    RotateRoutes,
    FetchOnce {
        timeout_secs: u64,
    },
    FastSettings,
    /// `option` absent: the master switch.
    SetFast {
        #[serde(default)]
        option: Option<FastOption>,
        on: bool,
    },
    ContactFast {
        contact: String,
    },
    SetContactFast {
        contact: String,
        option: FastOption,
        value: FastOverride,
    },
    FastConnect {
        contact: String,
    },
    FastSessions,
    DeliverySettings,
    SetDelivery {
        setting: DeliverySetting,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClientFrame {
    pub id: u64,
    pub req: Request,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerFrame {
    Hello { version: u32, app: String },
    Reply(Reply),
    Event(AppEvent),
}

/// The answer to request `id`: `err` if it failed, else `ok` (absent for
/// calls that return nothing).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Reply {
    pub id: u64,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub ok: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
}

impl Reply {
    pub fn new(id: u64, result: Result<Value, ApiError>) -> Self {
        match result {
            Ok(ok) => Self { id, ok, err: None },
            Err(e) => Self {
                id,
                ok: Value::Null,
                err: Some(e.message),
            },
        }
    }
}

fn json<T: Serialize>(v: T) -> Result<Value, ApiError> {
    serde_json::to_value(v).map_err(|e| ApiError::new(format!("encoding: {e}")))
}

/// Runs one request against `api`.
pub async fn dispatch(api: &dyn Api, req: Request) -> Result<Value, ApiError> {
    use Request as R;
    match req {
        R::Info => json(api.info().await?),
        R::NetStatus => json(api.net_status().await?),
        R::Contacts => json(api.contacts().await?),
        R::History { contact, limit } => json(api.history(&contact, limit).await?),
        R::Files { contact } => json(api.files(&contact).await?),
        R::FileData { message_id } => json(api.file_data(message_id).await?),
        R::Send { contact, text } => json(api.send(&contact, &text).await?),
        R::SendFile { contact, name, data } => json(api.send_file(&contact, &name, data).await?),
        R::Invite => json(api.invite().await?),
        R::AddContact { invite, name } => json(api.add_contact(&invite, &name).await?),
        R::SafetyNumber { contact } => json(api.safety_number(&contact).await?),
        R::SetVerified { contact, verified } => json(api.set_verified(&contact, verified).await?),
        R::RemoveContact { contact } => json(api.remove_contact(&contact).await?),
        R::SetBlocked { contact, blocked } => json(api.set_blocked(&contact, blocked).await?),
        R::Devices => json(api.devices().await?),
        R::LinkCode => json(api.link_code().await?),
        R::LinkDevice { code } => json(api.link_device(&code).await?),
        R::RevokeDevice { device } => json(api.revoke_device(&device).await?),
        R::RecoveryPhrase => json(api.recovery_phrase().await?.as_str()),
        R::PromoteToPrimary { phrase } => json(api.promote_to_primary(&phrase).await?),
        R::Relays => json(api.relays().await?),
        R::AddRelay { address, code } => json(api.add_relay(&address, code).await?),
        R::SetRelayCode { address, code } => json(api.set_relay_code(&address, &code).await?),
        R::RefusedRelays => json(api.refused_relays().await?),
        R::RemoveRelay { address } => json(api.remove_relay(&address).await?),
        R::RotateRoutes => json(api.rotate_routes().await?),
        R::FetchOnce { timeout_secs } => json(api.fetch_once(Duration::from_secs(timeout_secs)).await?),
        R::FastSettings => json(api.fast_settings().await?),
        R::SetFast { option, on } => json(api.set_fast(option, on).await?),
        R::ContactFast { contact } => json(api.contact_fast(&contact).await?),
        R::SetContactFast { contact, option, value } => json(api.set_contact_fast(&contact, option, value).await?),
        R::FastConnect { contact } => json(api.fast_connect(&contact).await?),
        R::FastSessions => json(api.fast_sessions().await?),
        R::DeliverySettings => json(api.delivery_settings().await?),
        R::SetDelivery { setting } => json(api.set_delivery(setting).await?),
    }
}

/// Reads one line (without its newline) into `buf`. `Ok(false)` at a clean
/// end of stream; an error if the line exceeds [`MAX_LINE`].
pub async fn read_line<R: AsyncBufRead + Unpin>(r: &mut R, buf: &mut Vec<u8>) -> io::Result<bool> {
    buf.clear();
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            if buf.is_empty() {
                return Ok(false);
            }
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if buf.len() + take > MAX_LINE + 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        buf.extend_from_slice(&chunk[..take]);
        r.consume(take);
        if done {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(true);
        }
    }
}

/// `frame` as one line, newline included.
pub fn encode<T: Serialize>(frame: &T) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(frame).map_err(io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}
