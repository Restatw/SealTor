//! [`Api`] on a core that lives in this process.

use crate::{
    Api, AppEvent, ContactInfo, FastOption, FastOverride, FastSession, FastSettings, FileData, FileInfo, GroupAction,
    GroupChange, GroupInfo, GroupTransport, Info, MessageInfo, MotionRequest, NetStatus, OwnDevice, ProposalInfo,
    Result,
};
use async_trait::async_trait;
use sealtor_core::{Core, Event};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Events waiting for a slow subscriber before it starts losing them.
const EVENT_BUFFER: usize = 4096;

/// Owns the core, fans its events out to any number of subscribers and keeps
/// the network state for late ones.
pub struct Local {
    core: Arc<Core>,
    events: broadcast::Sender<AppEvent>,
    net: Mutex<NetStatus>,
}

impl Local {
    /// Wraps an open core. `core_events` is the receiver [`Core::open`]
    /// returned; must be called inside a Tokio runtime.
    pub fn new(core: Arc<Core>, mut core_events: mpsc::UnboundedReceiver<Event>) -> Arc<Self> {
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        let me = Arc::new(Self {
            core,
            events,
            net: Mutex::new(NetStatus::default()),
        });
        let weak: Weak<Self> = Arc::downgrade(&me);
        tokio::spawn(async move {
            while let Some(e) = core_events.recv().await {
                match weak.upgrade() {
                    Some(me) => me.emit(AppEvent::Core(e)),
                    None => break,
                }
            }
        });
        me
    }

    pub fn core(&self) -> &Arc<Core> {
        &self.core
    }

    /// Records `ev` in the network state and hands it to every subscriber.
    pub fn emit(&self, ev: AppEvent) {
        self.net.lock().unwrap().apply(&ev);
        let _ = self.events.send(ev);
    }

    /// Every event from now on. A subscriber that falls more than a few
    /// thousand events behind loses the oldest ones (and is told so).
    pub fn subscribe(&self) -> broadcast::Receiver<AppEvent> {
        self.events.subscribe()
    }

    /// [`Local::subscribe`] as an unbounded channel; a gap shows up as a
    /// warning event.
    pub fn events(&self) -> mpsc::UnboundedReceiver<AppEvent> {
        let mut sub = self.subscribe();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let ev = match sub.recv().await {
                    Ok(ev) => ev,
                    Err(broadcast::error::RecvError::Lagged(n)) => lagged(n),
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if tx.send(ev).is_err() {
                    break;
                }
            }
        });
        rx
    }
}

/// What a subscriber gets in place of the `n` events it missed.
pub(crate) fn lagged(n: u64) -> AppEvent {
    AppEvent::Core(Event::Warning(format!(
        "{n} events were dropped (the interface fell behind); reopen the conversation to refresh it"
    )))
}

#[async_trait]
impl Api for Local {
    async fn info(&self) -> Result<Info> {
        let c = &self.core;
        Ok(Info {
            device_name: c.device_name(),
            device_id: c.device_id_hex(),
            account_id: c.account_id_hex(),
            primary: c.is_primary(),
            mode: c.mode(),
        })
    }

    async fn net_status(&self) -> Result<NetStatus> {
        Ok(self.net.lock().unwrap().clone())
    }

    async fn contacts(&self) -> Result<Vec<ContactInfo>> {
        let blocked = self.core.blocked().await?;
        Ok(self
            .core
            .contacts()
            .await?
            .into_iter()
            .map(|c| {
                let b = blocked.contains(&c.account_id);
                ContactInfo { blocked: b, ..c.into() }
            })
            .collect())
    }

    async fn history(&self, contact: &str, limit: u32) -> Result<Vec<MessageInfo>> {
        Ok(self
            .core
            .history(contact, limit)
            .await?
            .into_iter()
            .map(Into::into)
            .collect())
    }

    async fn files(&self, contact: &str) -> Result<Vec<FileInfo>> {
        Ok(self.core.files(contact).await?)
    }

    async fn file_data(&self, message_id: Uuid) -> Result<FileData> {
        let (name, data) = self.core.file_data(message_id).await?;
        Ok(FileData { name, data })
    }

    async fn send(&self, contact: &str, text: &str) -> Result<Uuid> {
        Ok(self.core.send(contact, text).await?)
    }

    async fn send_file(&self, contact: &str, name: &str, data: Vec<u8>) -> Result<FileInfo> {
        Ok(self.core.send_file(contact, name, data).await?)
    }

    async fn invite(&self) -> Result<String> {
        Ok(self.core.invite().await?)
    }

    async fn add_contact(&self, invite: &str, name: &str) -> Result<String> {
        Ok(self.core.add_contact(invite, name).await?)
    }

    async fn safety_number(&self, contact: &str) -> Result<String> {
        Ok(self.core.safety_number(contact).await?)
    }

    async fn set_verified(&self, contact: &str, verified: bool) -> Result<()> {
        Ok(self.core.set_verified(contact, verified).await?)
    }

    async fn set_blocked(&self, contact: &str, blocked: bool) -> Result<String> {
        Ok(self.core.set_blocked(contact, blocked).await?)
    }

    async fn remove_contact(&self, contact: &str) -> Result<()> {
        Ok(self.core.remove_contact(contact).await?)
    }

    async fn devices(&self) -> Result<Vec<OwnDevice>> {
        Ok(self.core.devices().await?)
    }

    async fn link_code(&self) -> Result<String> {
        Ok(self.core.link_code().await?)
    }

    async fn link_device(&self, code: &str) -> Result<String> {
        Ok(self.core.link_device(code).await?)
    }

    async fn revoke_device(&self, device: &str) -> Result<String> {
        Ok(self.core.revoke_device(device).await?)
    }

    async fn recovery_phrase(&self) -> Result<Zeroizing<String>> {
        Ok(self.core.recovery_phrase().await?)
    }

    async fn promote_to_primary(&self, phrase: &str) -> Result<()> {
        Ok(self.core.promote_to_primary(phrase).await?)
    }

    async fn relays(&self) -> Result<Vec<String>> {
        Ok(self.core.relays())
    }

    async fn add_relay(&self, address: &str, code: Option<String>) -> Result<bool> {
        Ok(self.core.add_relay_with_code(address, code.as_deref()).await?)
    }

    async fn set_relay_code(&self, address: &str, code: &str) -> Result<()> {
        Ok(self.core.set_relay_code(address, code).await?)
    }

    async fn refused_relays(&self) -> Result<Vec<String>> {
        Ok(self.core.refused_relays())
    }

    async fn remove_relay(&self, address: &str) -> Result<bool> {
        Ok(self.core.remove_relay(address).await?)
    }

    async fn rotate_routes(&self) -> Result<()> {
        Ok(self.core.rotate_routes().await?)
    }

    async fn fetch_once(&self, timeout: Duration) -> Result<usize> {
        Ok(self.core.fetch_once(timeout).await?)
    }

    async fn fast_settings(&self) -> Result<FastSettings> {
        Ok(self.core.fast_settings().await?)
    }

    async fn set_fast(&self, option: Option<FastOption>, on: bool) -> Result<()> {
        Ok(self.core.set_fast(option, on).await?)
    }

    async fn contact_fast(&self, contact: &str) -> Result<Vec<(FastOption, FastOverride)>> {
        Ok(self.core.contact_fast(contact).await?)
    }

    async fn set_contact_fast(&self, contact: &str, option: FastOption, value: FastOverride) -> Result<()> {
        Ok(self.core.set_contact_fast(contact, option, value).await?)
    }

    async fn fast_connect(&self, contact: &str) -> Result<()> {
        Ok(self.core.fast_connect(contact).await?)
    }

    async fn fast_sessions(&self) -> Result<Vec<FastSession>> {
        Ok(self.core.fast_sessions().await?)
    }

    async fn group_info(&self) -> Result<Option<GroupInfo>> {
        Ok(self.core.group_info().await?)
    }

    async fn create_group(&self, name: &str, my_name: &str, transport: GroupTransport) -> Result<GroupInfo> {
        Ok(self.core.create_group(name, my_name, transport).await?)
    }

    async fn focus(&self) -> Result<()> {
        self.core.focus();
        Ok(())
    }

    async fn group_invite(&self, max_uses: u8, manual: bool) -> Result<String> {
        Ok(self.core.group_invite(max_uses, manual).await?)
    }

    async fn join_group(&self, code: &str, my_name: &str) -> Result<String> {
        Ok(self.core.join_group(code, my_name).await?)
    }

    async fn group_send(&self, text: &str) -> Result<Uuid> {
        Ok(self.core.group_send(text).await?)
    }

    async fn group_history(&self, limit: u32) -> Result<Vec<MessageInfo>> {
        Ok(self
            .core
            .group_history(limit)
            .await?
            .into_iter()
            .map(|(m, from)| MessageInfo { from, ..m.into() })
            .collect())
    }

    async fn group_admin(&self, action: GroupAction) -> Result<Vec<GroupChange>> {
        Ok(self.core.group_admin(action).await?)
    }

    async fn group_leave(&self) -> Result<()> {
        Ok(self.core.group_leave().await?)
    }

    async fn group_set_direct(&self, on: bool) -> Result<()> {
        Ok(self.core.group_set_direct(on).await?)
    }

    async fn group_offer(&self, code: &str, names: Vec<String>) -> Result<usize> {
        Ok(self.core.group_offer(code, names).await?)
    }

    async fn group_send_file(&self, name: &str, data: Vec<u8>) -> Result<FileInfo> {
        Ok(self.core.group_send_file(name, data).await?)
    }

    async fn group_files(&self) -> Result<Vec<FileInfo>> {
        Ok(self.core.group_files().await?)
    }

    async fn group_propose(&self, motion: MotionRequest) -> Result<ProposalInfo> {
        Ok(self.core.group_propose(motion).await?)
    }

    async fn group_vote(&self, id: &str, veto: bool) -> Result<ProposalInfo> {
        Ok(self.core.group_vote(id, veto).await?)
    }

    async fn group_proposals(&self) -> Result<Vec<ProposalInfo>> {
        Ok(self.core.group_proposals().await?)
    }
}
