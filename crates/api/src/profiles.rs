//! The main account and its personas (docs/GROUPS.md §3), all open in this
//! process: one [`Local`] each, sharing one transport.
//!
//! This is also where personas follow the user's other devices: the main
//! core reports what they asked for (`PersonaAdded`, `PersonaLinkRequested`,
//! `PersonaRemoved`), and opening, linking and closing happen here.

use crate::{Accounts, Api, ApiError, AppEvent, Local, Result, Tagged};
use async_trait::async_trait;
use sealtor_core::{Core, CoreConfig, CoreError, Event, Mode, PersonaInfo, PersonaOpen};
use sealtor_transport::Transport;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};

const EVENT_BUFFER: usize = 4096;

/// An open persona.
#[derive(Clone)]
struct Open {
    info: PersonaInfo,
    local: Arc<Local>,
    /// The persona's account (hex); this copy is not linked while it differs.
    account: String,
    /// Created on this device.
    origin: bool,
    /// Without relays, gets the main account's when started (personas made
    /// with relays of their own, or for a Tor-only group, do not).
    auto_relays: bool,
}

impl Open {
    /// A copy that the persona's creator still has to link.
    fn unlinked(&self) -> bool {
        !self.origin && self.local.core().account_id_hex() != self.account
    }
}

/// Every account of this device that is open in this process.
pub struct Profiles {
    main: Arc<Local>,
    transport: Arc<dyn Transport>,
    personas: Mutex<BTreeMap<String, Open>>,
    events: broadcast::Sender<Tagged>,
    /// The network is up: personas opened from now on start right away.
    started: AtomicBool,
}

impl Profiles {
    /// Opens every persona of `main`. `transport` must be the one the main
    /// core was opened with (personas share it). Must run inside Tokio.
    pub async fn open(main: Arc<Local>, transport: Arc<dyn Transport>) -> Result<Arc<Self>> {
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        let me = Arc::new(Self {
            main: main.clone(),
            transport,
            personas: Mutex::new(BTreeMap::new()),
            events,
            started: AtomicBool::new(false),
        });
        me.forward(None, &main);
        // Deleted on another device while this one was not running.
        for p in main.core().removed_personas().await? {
            main.core().forget_persona(&p.id).await?;
        }
        for p in main.core().persona_configs().await? {
            me.open_persona(p)?;
        }
        me.follow_other_devices();
        Ok(me)
    }

    /// Acts on what our other devices ask for (see the module docs).
    fn follow_other_devices(self: &Arc<Self>) {
        let mut sub = self.main.subscribe();
        let weak: Weak<Self> = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                let ev = match sub.recv().await {
                    Ok(AppEvent::Core(ev)) => ev,
                    Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let Some(me) = weak.upgrade() else { break };
                let res = match &ev {
                    Event::PersonaAdded { id, .. } => me.added_elsewhere(id).await,
                    Event::PersonaLinkRequested { id } => me.link_requested(id).await,
                    Event::PersonaRemoved { id, .. } => me
                        .close_and(id, |core, id| async move { core.forget_persona(&id).await })
                        .await
                        .map(|_| ()),
                    _ => Ok(()),
                };
                if let Err(e) = res {
                    me.main
                        .emit(AppEvent::Core(Event::Warning(format!("persona sync: {e}"))));
                }
            }
        });
    }

    /// Another device made a persona: open our copy and ask to be linked.
    async fn added_elsewhere(&self, id: &str) -> Result<()> {
        if self.personas.lock().unwrap().contains_key(id) {
            return Ok(());
        }
        let Some(p) = self
            .main
            .core()
            .persona_configs()
            .await?
            .into_iter()
            .find(|p| p.info.id == id)
        else {
            return Ok(());
        };
        let open = self.open_persona(p)?;
        if self.started.load(Ordering::SeqCst) {
            self.start_one(&open).await?;
            self.ask_to_be_linked(&open).await?;
        }
        Ok(())
    }

    /// Sends the creator of an unlinked copy a link code for it.
    async fn ask_to_be_linked(&self, open: &Open) -> Result<()> {
        if open.unlinked() {
            let code = open.local.core().persona_link_code().await?;
            self.main.core().send_persona_link_code(&open.info.id, &code).await?;
        }
        Ok(())
    }

    /// A device that added one of our personas sent its link code.
    async fn link_requested(&self, id: &str) -> Result<()> {
        let codes = self.main.core().take_persona_link_codes(id);
        let Ok(open) = self.find(id) else { return Ok(()) };
        for code in codes {
            match open.local.core().link_device(&code).await {
                Ok(_) | Err(CoreError::AlreadyLinked) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    pub fn main(&self) -> &Arc<Local> {
        &self.main
    }

    /// Every event of every account, tagged with the persona it belongs to.
    pub fn subscribe(&self) -> broadcast::Receiver<Tagged> {
        self.events.subscribe()
    }

    /// [`Profiles::subscribe`] as an unbounded channel.
    pub fn events(&self) -> mpsc::UnboundedReceiver<Tagged> {
        let mut sub = self.subscribe();
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            loop {
                let ev = match sub.recv().await {
                    Ok(ev) => ev,
                    Err(broadcast::error::RecvError::Lagged(n)) => Tagged {
                        persona: None,
                        event: crate::local::lagged(n),
                    },
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if tx.send(ev).is_err() {
                    break;
                }
            }
        });
        rx
    }

    fn forward(&self, persona: Option<String>, local: &Arc<Local>) {
        let mut sub = local.subscribe();
        let tx = self.events.clone();
        tokio::spawn(async move {
            loop {
                let event = match sub.recv().await {
                    Ok(ev) => ev,
                    Err(broadcast::error::RecvError::Lagged(n)) => crate::local::lagged(n),
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                let _ = tx.send(Tagged {
                    persona: persona.clone(),
                    event,
                });
            }
        });
    }

    fn open_persona(&self, p: PersonaOpen) -> Result<Open> {
        let info = p.info.clone();
        let (core, events) = Core::open(CoreConfig {
            data_dir: p.data_dir,
            secret: p.secret,
            transport: self.transport.clone(),
            mode: Mode::Mobile,
        })
        .map_err(|e| ApiError::new(format!("cannot open persona {}: {e}", info.label)))?;
        let local = Local::new(Arc::new(core), events);
        self.forward(Some(info.id.clone()), &local);
        let open = Open {
            info,
            local,
            account: p.account,
            origin: p.origin,
            auto_relays: true,
        };
        self.personas.lock().unwrap().insert(open.info.id.clone(), open.clone());
        Ok(open)
    }

    /// Starts the personas' networking; called once the main account's is up.
    /// A persona without a mailbox gets one on each relay of the main account,
    /// and a copy that is not linked yet asks its creator again.
    pub async fn start_personas(&self) {
        self.started.store(true, Ordering::SeqCst);
        let all: Vec<_> = self.personas.lock().unwrap().values().cloned().collect();
        for open in all {
            let res = match self.start_one(&open).await {
                Ok(()) => self.ask_to_be_linked(&open).await,
                e => e,
            };
            if let Err(e) = res {
                open.local.emit(AppEvent::NetFailed(e.to_string()));
            }
        }
    }

    async fn start_one(&self, open: &Open) -> Result<()> {
        let local = &open.local;
        let core = local.core();
        let tor_only = core
            .group_info()
            .await?
            .is_some_and(|g| g.transport == sealtor_core::GroupTransport::Tor);
        if core.relays().is_empty() && open.auto_relays && !tor_only {
            for r in self.main.core().relays() {
                // The main account's access code, for a private relay.
                let code = self.main.core().relay_code(&r);
                if core.add_relay_with_code(&r, code.as_deref()).await? {
                    local.emit(AppEvent::MailboxCreated { relay: r });
                }
            }
        }
        core.start().await?;
        local.emit(AppEvent::Started);
        Ok(())
    }

    /// Stops every account's networking (before the process exits).
    pub async fn pause_all(&self) -> Result<()> {
        let all: Vec<_> = self.personas.lock().unwrap().values().cloned().collect();
        for open in all {
            open.local.core().pause().await?;
        }
        Ok(self.main.core().pause().await?)
    }

    fn find(&self, persona: &str) -> Result<Open> {
        let map = self.personas.lock().unwrap();
        map.get(persona)
            .or_else(|| map.values().find(|o| o.info.label == persona))
            .cloned()
            .ok_or_else(|| ApiError::from(CoreError::UnknownPersona(persona.to_owned())))
    }

    /// The account `persona` (an id or a label), or the main account.
    pub fn local(&self, persona: Option<&str>) -> Result<Arc<Local>> {
        match persona {
            None => Ok(self.main.clone()),
            Some(p) => Ok(self.find(p)?.local),
        }
    }

    /// Closes a persona, then runs `then` (which erases it) on the main core,
    /// retrying while requests still running hold the persona open.
    async fn close_and<F, Fut>(&self, persona: &str, then: F) -> Result<PersonaInfo>
    where
        F: Fn(Arc<Core>, String) -> Fut,
        Fut: std::future::Future<Output = sealtor_core::Result<PersonaInfo>>,
    {
        let id = match self.find(persona) {
            Ok(open) => {
                self.personas.lock().unwrap().remove(&open.info.id);
                open.local.core().pause().await?;
                open.info.id
            }
            // Not open (e.g. deleted elsewhere before it was opened here).
            Err(_) if hex::decode(persona).is_ok_and(|b| b.len() == 16) => persona.to_owned(),
            Err(e) => return Err(e),
        };
        for _ in 0..50 {
            match then(self.main.core().clone(), id.clone()).await {
                Err(CoreError::Busy) => tokio::time::sleep(Duration::from_millis(100)).await,
                r => return Ok(r?),
            }
        }
        Err(ApiError::new("the persona is still in use; try again"))
    }
}

#[async_trait]
impl Accounts for Profiles {
    async fn personas(&self) -> Result<Vec<PersonaInfo>> {
        Ok(self.main.core().personas().await?)
    }

    async fn create_persona(&self, label: &str, relays: Option<Vec<crate::RelayChoice>>) -> Result<PersonaInfo> {
        let p = self.main.core().create_persona(label).await?;
        let info = p.info.clone();
        let mut open = self.open_persona(p)?;
        if let Some(relays) = relays {
            open.auto_relays = false;
            self.personas.lock().unwrap().insert(info.id.clone(), open.clone());
            for r in relays {
                // No code given: the main account's, if it uses that relay.
                let code = r.code.or_else(|| self.main.core().relay_code(&r.address));
                open.local
                    .core()
                    .add_relay_with_code(&r.address, code.as_deref())
                    .await?;
            }
        }
        if self.started.load(Ordering::SeqCst) {
            self.start_one(&open).await?;
        }
        Ok(info)
    }

    async fn delete_persona(&self, persona: &str) -> Result<PersonaInfo> {
        // Only personas that are open here: ids or labels of others are refused.
        self.find(persona)?;
        self.close_and(persona, |core, id| async move { core.delete_persona(&id).await })
            .await
    }

    fn account(&self, persona: Option<&str>) -> Result<Arc<dyn Api>> {
        Ok(self.local(persona)?)
    }
}
