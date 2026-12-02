//! [`Api`] through the daemon's local endpoint.

use crate::ipc::{self, BoxConn};
use crate::wire::{self, ClientFrame, PROTOCOL_VERSION, Reply, Request, ServerFrame};
use crate::{
    Accounts, Api, ApiError, ContactInfo, FastOption, FastOverride, FastSession, FastSettings, FileData, FileInfo,
    GroupAction, GroupChange, GroupInfo, GroupTransport, Info, MessageInfo, MotionRequest, NetStatus, OwnDevice,
    PersonaInfo, ProposalInfo, RelayChoice, Result, Tagged,
};
use async_trait::async_trait;
use serde::de::DeserializeOwned;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;
use zeroize::Zeroizing;

type Pending = Arc<Mutex<Option<HashMap<u64, oneshot::Sender<Reply>>>>>;

struct Conn {
    writer: tokio::sync::Mutex<WriteHalf<BoxConn>>,
    /// `None` once the connection is gone.
    pending: Pending,
    next_id: AtomicU64,
}

/// A connection to `sealtor daemon`, speaking for the main account or, from
/// [`Accounts::account`], for one persona (on the same connection).
pub struct RemoteClient {
    conn: Arc<Conn>,
    persona: Option<String>,
    /// What the daemon said it is, e.g. `sealtor 0.1.0`.
    pub server: String,
}

impl RemoteClient {
    /// Connects to the daemon serving `data_dir`. Its events arrive on the
    /// returned channel, which closes when the connection does.
    pub async fn connect(data_dir: &Path) -> io::Result<(Self, mpsc::UnboundedReceiver<Tagged>)> {
        Self::over(ipc::connect(data_dir).await?).await
    }

    /// The client side of the protocol on an already open connection.
    pub async fn over(conn: BoxConn) -> io::Result<(Self, mpsc::UnboundedReceiver<Tagged>)> {
        let (r, w) = tokio::io::split(conn);
        let mut reader = BufReader::new(r);
        let mut line = Vec::new();
        let bad = |what: String| io::Error::new(io::ErrorKind::InvalidData, what);
        if !wire::read_line(&mut reader, &mut line).await? {
            return Err(bad("the daemon closed the connection".into()));
        }
        let server = match serde_json::from_slice(&line) {
            Ok(ServerFrame::Hello { version, app }) if version == PROTOCOL_VERSION => app,
            Ok(ServerFrame::Hello { version, app }) => {
                return Err(bad(format!(
                    "{app} speaks protocol version {version}, this program {PROTOCOL_VERSION}: update both to the same release"
                )));
            }
            _ => return Err(bad("not a SealTor daemon".into())),
        };
        let pending: Pending = Arc::new(Mutex::new(Some(HashMap::new())));
        let (events_tx, events) = mpsc::unbounded_channel();
        tokio::spawn(read_loop(reader, pending.clone(), events_tx));
        Ok((
            Self {
                conn: Arc::new(Conn {
                    writer: tokio::sync::Mutex::new(w),
                    pending,
                    next_id: AtomicU64::new(1),
                }),
                persona: None,
                server,
            },
            events,
        ))
    }

    async fn call<T: DeserializeOwned>(&self, req: Request) -> Result<T> {
        let gone = || ApiError::new("the connection to the daemon was closed");
        let c = &self.conn;
        let id = c.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        c.pending.lock().unwrap().as_mut().ok_or_else(gone)?.insert(id, tx);
        let line = wire::encode(&ClientFrame {
            id,
            persona: self.persona.clone(),
            req,
        })?;
        if let Err(e) = c.writer.lock().await.write_all(&line).await {
            if let Some(p) = c.pending.lock().unwrap().as_mut() {
                p.remove(&id);
            }
            return Err(e.into());
        }
        let reply = rx.await.map_err(|_| gone())?;
        match reply.err {
            Some(e) => Err(ApiError::new(e)),
            None => serde_json::from_value(reply.ok)
                .map_err(|e| ApiError::new(format!("unexpected reply from the daemon: {e}"))),
        }
    }
}

async fn read_loop(mut reader: BufReader<ReadHalf<BoxConn>>, pending: Pending, events: mpsc::UnboundedSender<Tagged>) {
    let mut line = Vec::new();
    while let Ok(true) = wire::read_line(&mut reader, &mut line).await {
        match serde_json::from_slice(&line) {
            Ok(ServerFrame::Reply(r)) => {
                let waiter = pending.lock().unwrap().as_mut().and_then(|p| p.remove(&r.id));
                if let Some(w) = waiter {
                    let _ = w.send(r);
                }
            }
            Ok(ServerFrame::Event(e)) => {
                let _ = events.send(e);
            }
            Ok(ServerFrame::Hello { .. }) => {}
            Err(e) => tracing::warn!("ignoring a frame from the daemon: {e}"),
        }
    }
    // Fail every call still waiting, and any made from now on.
    pending.lock().unwrap().take();
}

#[async_trait]
impl Accounts for RemoteClient {
    async fn personas(&self) -> Result<Vec<PersonaInfo>> {
        self.main().call(Request::Personas).await
    }

    async fn create_persona(&self, label: &str, relays: Option<Vec<RelayChoice>>) -> Result<PersonaInfo> {
        self.main()
            .call(Request::CreatePersona {
                label: label.into(),
                relays,
            })
            .await
    }

    async fn delete_persona(&self, persona: &str) -> Result<PersonaInfo> {
        self.main()
            .call(Request::DeletePersona {
                persona: persona.into(),
            })
            .await
    }

    fn account(&self, persona: Option<&str>) -> Result<Arc<dyn Api>> {
        Ok(Arc::new(Self {
            conn: self.conn.clone(),
            persona: persona.map(str::to_owned),
            server: self.server.clone(),
        }))
    }
}

impl RemoteClient {
    fn main(&self) -> Self {
        Self {
            conn: self.conn.clone(),
            persona: None,
            server: self.server.clone(),
        }
    }
}

#[async_trait]
impl Api for RemoteClient {
    async fn info(&self) -> Result<Info> {
        self.call(Request::Info).await
    }

    async fn net_status(&self) -> Result<NetStatus> {
        self.call(Request::NetStatus).await
    }

    async fn contacts(&self) -> Result<Vec<ContactInfo>> {
        self.call(Request::Contacts).await
    }

    async fn history(&self, contact: &str, limit: u32) -> Result<Vec<MessageInfo>> {
        self.call(Request::History {
            contact: contact.into(),
            limit,
        })
        .await
    }

    async fn files(&self, contact: &str) -> Result<Vec<FileInfo>> {
        self.call(Request::Files {
            contact: contact.into(),
        })
        .await
    }

    async fn file_data(&self, message_id: Uuid) -> Result<FileData> {
        self.call(Request::FileData { message_id }).await
    }

    async fn send(&self, contact: &str, text: &str) -> Result<Uuid> {
        self.call(Request::Send {
            contact: contact.into(),
            text: text.into(),
        })
        .await
    }

    async fn send_file(&self, contact: &str, name: &str, data: Vec<u8>) -> Result<FileInfo> {
        self.call(Request::SendFile {
            contact: contact.into(),
            name: name.into(),
            data,
        })
        .await
    }

    async fn invite(&self) -> Result<String> {
        self.call(Request::Invite).await
    }

    async fn add_contact(&self, invite: &str, name: &str) -> Result<String> {
        self.call(Request::AddContact {
            invite: invite.into(),
            name: name.into(),
        })
        .await
    }

    async fn safety_number(&self, contact: &str) -> Result<String> {
        self.call(Request::SafetyNumber {
            contact: contact.into(),
        })
        .await
    }

    async fn set_verified(&self, contact: &str, verified: bool) -> Result<()> {
        self.call(Request::SetVerified {
            contact: contact.into(),
            verified,
        })
        .await
    }

    async fn set_blocked(&self, contact: &str, blocked: bool) -> Result<String> {
        self.call(Request::SetBlocked {
            contact: contact.into(),
            blocked,
        })
        .await
    }

    async fn remove_contact(&self, contact: &str) -> Result<()> {
        self.call(Request::RemoveContact {
            contact: contact.into(),
        })
        .await
    }

    async fn devices(&self) -> Result<Vec<OwnDevice>> {
        self.call(Request::Devices).await
    }

    async fn link_code(&self) -> Result<String> {
        self.call(Request::LinkCode).await
    }

    async fn link_device(&self, code: &str) -> Result<String> {
        self.call(Request::LinkDevice { code: code.into() }).await
    }

    async fn revoke_device(&self, device: &str) -> Result<String> {
        self.call(Request::RevokeDevice { device: device.into() }).await
    }

    async fn recovery_phrase(&self) -> Result<Zeroizing<String>> {
        self.call(Request::RecoveryPhrase).await.map(Zeroizing::new)
    }

    async fn promote_to_primary(&self, phrase: &str) -> Result<()> {
        self.call(Request::PromoteToPrimary { phrase: phrase.into() }).await
    }

    async fn relays(&self) -> Result<Vec<String>> {
        self.call(Request::Relays).await
    }

    async fn add_relay(&self, address: &str, code: Option<String>) -> Result<bool> {
        self.call(Request::AddRelay {
            address: address.into(),
            code,
        })
        .await
    }

    async fn set_relay_code(&self, address: &str, code: &str) -> Result<()> {
        self.call(Request::SetRelayCode {
            address: address.into(),
            code: code.into(),
        })
        .await
    }

    async fn refused_relays(&self) -> Result<Vec<String>> {
        self.call(Request::RefusedRelays).await
    }

    async fn remove_relay(&self, address: &str) -> Result<bool> {
        self.call(Request::RemoveRelay {
            address: address.into(),
        })
        .await
    }

    async fn rotate_routes(&self) -> Result<()> {
        self.call(Request::RotateRoutes).await
    }

    async fn fetch_once(&self, timeout: Duration) -> Result<usize> {
        self.call(Request::FetchOnce {
            timeout_secs: timeout.as_secs().max(1),
        })
        .await
    }

    async fn fast_settings(&self) -> Result<FastSettings> {
        self.call(Request::FastSettings).await
    }

    async fn set_fast(&self, option: Option<FastOption>, on: bool) -> Result<()> {
        self.call(Request::SetFast { option, on }).await
    }

    async fn contact_fast(&self, contact: &str) -> Result<Vec<(FastOption, FastOverride)>> {
        self.call(Request::ContactFast {
            contact: contact.into(),
        })
        .await
    }

    async fn set_contact_fast(&self, contact: &str, option: FastOption, value: FastOverride) -> Result<()> {
        self.call(Request::SetContactFast {
            contact: contact.into(),
            option,
            value,
        })
        .await
    }

    async fn fast_connect(&self, contact: &str) -> Result<()> {
        self.call(Request::FastConnect {
            contact: contact.into(),
        })
        .await
    }

    async fn fast_sessions(&self) -> Result<Vec<FastSession>> {
        self.call(Request::FastSessions).await
    }

    async fn group_info(&self) -> Result<Option<GroupInfo>> {
        self.call(Request::GroupInfo).await
    }

    async fn create_group(&self, name: &str, my_name: &str, transport: GroupTransport) -> Result<GroupInfo> {
        self.call(Request::CreateGroup {
            name: name.into(),
            my_name: my_name.into(),
            transport,
        })
        .await
    }

    async fn focus(&self) -> Result<()> {
        self.call(Request::Focus).await
    }

    async fn group_invite(&self, max_uses: u8, manual: bool) -> Result<String> {
        self.call(Request::GroupInvite { max_uses, manual }).await
    }

    async fn join_group(&self, code: &str, my_name: &str) -> Result<String> {
        self.call(Request::JoinGroup {
            code: code.into(),
            my_name: my_name.into(),
        })
        .await
    }

    async fn group_send(&self, text: &str) -> Result<Uuid> {
        self.call(Request::GroupSend { text: text.into() }).await
    }

    async fn group_history(&self, limit: u32) -> Result<Vec<MessageInfo>> {
        self.call(Request::GroupHistory { limit }).await
    }

    async fn group_admin(&self, action: GroupAction) -> Result<Vec<GroupChange>> {
        self.call(Request::GroupAdmin { action }).await
    }

    async fn group_leave(&self) -> Result<()> {
        self.call(Request::GroupLeave).await
    }

    async fn group_set_direct(&self, on: bool) -> Result<()> {
        self.call(Request::GroupSetDirect { on }).await
    }

    async fn group_offer(&self, code: &str, names: Vec<String>) -> Result<usize> {
        self.call(Request::GroupOffer {
            code: code.into(),
            names,
        })
        .await
    }

    async fn group_send_file(&self, name: &str, data: Vec<u8>) -> Result<FileInfo> {
        self.call(Request::GroupSendFile {
            name: name.into(),
            data,
        })
        .await
    }

    async fn group_files(&self) -> Result<Vec<FileInfo>> {
        self.call(Request::GroupFiles).await
    }

    async fn group_propose(&self, motion: MotionRequest) -> Result<ProposalInfo> {
        self.call(Request::GroupPropose { motion }).await
    }

    async fn group_vote(&self, id: &str, veto: bool) -> Result<ProposalInfo> {
        self.call(Request::GroupVote { id: id.into(), veto }).await
    }

    async fn group_proposals(&self) -> Result<Vec<ProposalInfo>> {
        self.call(Request::GroupProposals).await
    }
}
