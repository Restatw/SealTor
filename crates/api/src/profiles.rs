//! The main account and its personas (docs/GROUPS.md §3), all open in this
//! process: one [`Local`] each, sharing one transport.

use crate::{Accounts, Api, ApiError, AppEvent, Local, Result, Tagged};
use async_trait::async_trait;
use sealtor_core::{Core, CoreConfig, CoreError, Mode, PersonaInfo, PersonaOpen};
use sealtor_transport::Transport;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{broadcast, mpsc};

const EVENT_BUFFER: usize = 4096;

/// Every account of this device that is open in this process.
pub struct Profiles {
    main: Arc<Local>,
    transport: Arc<dyn Transport>,
    personas: Mutex<BTreeMap<String, (PersonaInfo, Arc<Local>)>>,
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
        for p in main.core().persona_configs().await? {
            me.open_persona(p)?;
        }
        Ok(me)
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

    fn open_persona(&self, p: PersonaOpen) -> Result<Arc<Local>> {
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
        self.personas
            .lock()
            .unwrap()
            .insert(info.id.clone(), (info, local.clone()));
        Ok(local)
    }

    /// Starts the personas' networking; called once the main account's is up.
    /// A persona without a mailbox gets one on each relay of the main account.
    pub async fn start_personas(&self) {
        self.started.store(true, Ordering::SeqCst);
        let all: Vec<_> = self.personas.lock().unwrap().values().cloned().collect();
        for (_, local) in all {
            if let Err(e) = self.start_one(&local).await {
                local.emit(AppEvent::NetFailed(e.to_string()));
            }
        }
    }

    async fn start_one(&self, local: &Arc<Local>) -> Result<()> {
        let core = local.core();
        if core.relays().is_empty() {
            for r in self.main.core().relays() {
                if core.add_relay(&r).await? {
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
        for (_, local) in all {
            local.core().pause().await?;
        }
        Ok(self.main.core().pause().await?)
    }

    fn find(&self, persona: &str) -> Result<(PersonaInfo, Arc<Local>)> {
        let map = self.personas.lock().unwrap();
        map.get(persona)
            .or_else(|| map.values().find(|(i, _)| i.label == persona))
            .cloned()
            .ok_or_else(|| ApiError::from(CoreError::UnknownPersona(persona.to_owned())))
    }

    /// The account `persona` (an id or a label), or the main account.
    pub fn local(&self, persona: Option<&str>) -> Result<Arc<Local>> {
        match persona {
            None => Ok(self.main.clone()),
            Some(p) => Ok(self.find(p)?.1),
        }
    }
}

#[async_trait]
impl Accounts for Profiles {
    async fn personas(&self) -> Result<Vec<PersonaInfo>> {
        Ok(self.main.core().personas().await?)
    }

    async fn create_persona(&self, label: &str) -> Result<PersonaInfo> {
        let p = self.main.core().create_persona(label).await?;
        let info = p.info.clone();
        let local = self.open_persona(p)?;
        if self.started.load(Ordering::SeqCst) {
            self.start_one(&local).await?;
        }
        Ok(info)
    }

    async fn delete_persona(&self, persona: &str) -> Result<PersonaInfo> {
        let (info, local) = self.find(persona)?;
        self.personas.lock().unwrap().remove(&info.id);
        local.core().pause().await?;
        drop(local);
        // Requests still running may hold it a moment longer.
        for _ in 0..50 {
            match self.main.core().delete_persona(&info.id).await {
                Err(CoreError::Busy) => tokio::time::sleep(Duration::from_millis(100)).await,
                r => return Ok(r?),
            }
        }
        Err(ApiError::new(format!(
            "persona {} is still in use; try again",
            info.label
        )))
    }

    fn account(&self, persona: Option<&str>) -> Result<Arc<dyn Api>> {
        Ok(self.local(persona)?)
    }
}
