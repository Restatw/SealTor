//! UI state: the transcript, the input line with its completion popup, and
//! the network status shown in the header. Pure state; drawing is in `ui`.

use crate::commands::{self, Arg, COMMANDS, Out, dim};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use sealtor_api::{AppEvent, GroupChange, GroupInfo, GroupState, NetStatus, PersonaInfo, Tagged, TorState};
use sealtor_app::clean;
use sealtor_core::{Event, FastState};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

/// Inside commands: "the group of the account the command runs on". On
/// screen a group's conversation is `#<its persona's label>` (contact names
/// never contain `#`), and the main loop maps one to the other.
pub const GROUP_CHAT: &str = "#group";

/// Oldest transcript entries are dropped beyond this (they stay in the database).
const MAX_ENTRIES: usize = 5000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Pending,
    Delivered,
    Relayed,
    Failed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Who {
    Me,
    Them,
    /// Sent by another device of our account.
    MyOtherDevice,
}

pub enum Entry {
    Msg {
        time: u64,
        who: Who,
        /// The contact this message is with.
        peer: String,
        body: String,
        status: Option<Status>,
        id: Option<Uuid>,
    },
    /// What the user typed (echoed like a prompt).
    Input(String),
    Lines(Vec<Line<'static>>),
}

#[derive(Default)]
pub enum Tor {
    #[default]
    Off,
    Starting(u8, String),
    Ready,
    Failed(String),
}

#[derive(Default)]
pub struct Net {
    pub tor: Tor,
    pub listening: Option<String>,
    /// Relay address → last known reachability.
    pub relays: BTreeMap<String, bool>,
    pub started: bool,
}

/// What the main loop must do after a key press.
pub enum Action {
    None,
    Quit,
    /// Run this input as a background command.
    Run(String),
    /// Send `text` to `to` in the background.
    Send {
        to: String,
        text: String,
    },
}

pub struct App {
    pub device: String,
    pub primary: bool,
    pub mobile: bool,
    /// The main account runs in mobile mode (personas always do).
    main_mobile: bool,
    /// The persona shown, or `None` for the main account.
    pub persona: Option<PersonaInfo>,
    /// The main account's personas, as last listed.
    pub personas: Vec<PersonaInfo>,
    /// New messages in the accounts not shown: persona id (`None`: main) → count.
    pub elsewhere: BTreeMap<Option<String>, usize>,
    /// Every persona's group, as last loaded (persona id → group). Groups
    /// are conversations like contacts, whatever account is shown.
    pub groups: BTreeMap<String, GroupInfo>,
    /// Attached to `sealtor daemon`: `Some(true)` while connected,
    /// `Some(false)` once the connection is lost; `None` in process.
    pub daemon: Option<bool>,
    /// Contacts with an open fast path (shown with ⚡).
    pub fast: std::collections::BTreeSet<String>,
    pub entries: Vec<Entry>,
    pub input: Vec<char>,
    pub cursor: usize,
    /// Rows scrolled up from the bottom (0 = follow new output).
    pub scroll: usize,
    pub chat: Option<String>,
    pub contacts: Vec<String>,
    pub unread: BTreeMap<String, usize>,
    pub net: Net,
    pub busy: usize,
    pub tick: usize,
    pub popup_sel: usize,
    /// Text to put on the clipboard on the next draw.
    pub clipboard: Option<String>,
    /// Screen rows of the transcript that a click copies, as drawn last.
    pub copy_rows: Vec<(u16, String)>,
    /// A short notice in the footer, and since when.
    pub flash: Option<(String, std::time::Instant)>,
    history: Vec<String>,
    history_pos: Option<usize>,
    /// Statuses that arrived before the message entry did.
    early_status: HashMap<Uuid, Status>,
    /// Files still arriving: message id → (from, name).
    incoming_files: HashMap<Uuid, (String, String)>,
}

impl App {
    pub fn new(device: String, primary: bool, mobile: bool) -> Self {
        Self {
            device,
            primary,
            mobile,
            main_mobile: mobile,
            persona: None,
            personas: Vec::new(),
            elsewhere: BTreeMap::new(),
            groups: BTreeMap::new(),
            daemon: None,
            fast: Default::default(),
            entries: Vec::new(),
            input: Vec::new(),
            cursor: 0,
            scroll: 0,
            chat: None,
            contacts: Vec::new(),
            unread: BTreeMap::new(),
            net: Net::default(),
            busy: 0,
            tick: 0,
            popup_sel: 0,
            clipboard: None,
            copy_rows: Vec::new(),
            flash: None,
            history: Vec::new(),
            history_pos: None,
            early_status: HashMap::new(),
            incoming_files: HashMap::new(),
        }
    }

    pub fn push(&mut self, mut e: Entry) {
        // A delivery report may have arrived before the message entry.
        if let Entry::Msg {
            id: Some(id),
            status: status @ Some(Status::Pending),
            ..
        } = &mut e
            && let Some(early) = self.early_status.remove(id)
        {
            *status = Some(early);
        }
        self.entries.push(e);
        if self.entries.len() > MAX_ENTRIES {
            self.entries.drain(..self.entries.len() - MAX_ENTRIES);
        }
    }

    pub fn lines(&mut self, lines: Vec<Line<'static>>) {
        self.push(Entry::Lines(lines));
    }

    pub fn note(&mut self, s: impl Into<String>) {
        self.lines(vec![dim(format!("• {}", s.into()))]);
    }

    pub fn warn(&mut self, s: impl Into<String>) {
        self.lines(vec![Line::styled(
            format!("! {}", s.into()),
            Style::new().fg(Color::Yellow),
        )]);
    }

    pub fn error(&mut self, s: impl Into<String>) {
        self.lines(vec![Line::styled(
            format!("✗ {}", s.into()),
            Style::new().fg(Color::Red),
        )]);
    }

    pub fn set_status(&mut self, id: Uuid, new: Status) {
        for e in self.entries.iter_mut().rev() {
            if let Entry::Msg {
                id: Some(i),
                status: Some(s),
                ..
            } = e
                && *i == id
            {
                // "Delivered" is final; a later "relayed" for another device doesn't undo it.
                if *s != Status::Delivered {
                    *s = new;
                }
                return;
            }
        }
        self.early_status.insert(id, new);
    }

    pub fn apply(&mut self, out: Out) {
        match out {
            Out::Lines(l) => self.lines(l),
            Out::Entries(es) => es.into_iter().for_each(|e| self.push(e)),
            Out::Contacts(c) => self.contacts = c,
            Out::Chat(name) => {
                self.unread.remove(&name);
                let (before, after) = (self.speaker(self.chat.as_deref()), self.speaker(Some(&name)));
                self.chat = Some(name);
                if before != after {
                    // Say who is talking now: a group persona or the account shown.
                    self.note(after);
                }
            }
            Out::Copy(text) => self.clipboard = Some(text),
            Out::Personas(p) => self.personas = p,
            // Swapping the account and reloading the group are the main loop's job.
            Out::Switch(_) | Out::GroupChanged => {}
        }
    }

    fn persona_id(&self) -> Option<&str> {
        self.persona.as_ref().map(|p| p.id.as_str())
    }

    /// A group's conversation key.
    pub fn group_key(&self, persona_id: &str) -> String {
        format!("#{}", self.account_label(Some(persona_id)))
    }

    /// The persona whose group a conversation key names.
    pub fn group_of(&self, key: &str) -> Option<String> {
        key.strip_prefix('#')?;
        self.groups.keys().find(|id| self.group_key(id) == key).cloned()
    }

    /// The persona whose group is the open conversation.
    pub fn chat_group(&self) -> Option<String> {
        self.chat.as_deref().and_then(|c| self.group_of(c))
    }

    /// Who speaks in a conversation, in words.
    fn speaker(&self, chat: Option<&str>) -> String {
        match chat.and_then(|c| self.group_of(c)) {
            Some(id) => {
                let key = self.group_key(&id);
                let me = self.groups.get(&id).map(|g| clean(&g.me)).unwrap_or_default();
                tr!(
                    "現在在 {key} 以「{me}」發言（虛擬身分，和主帳號無關）",
                    "now writing in {key} as \"{me}\" (a persona, apart from your main account)"
                )
            }
            None => match &self.persona {
                Some(p) => {
                    let label = clean(&p.label);
                    tr!(
                        "現在以虛擬身分「{label}」發言",
                        "now writing as the persona \"{label}\""
                    )
                }
                None => trs!("現在以你的主帳號發言", "now writing as your main account").to_owned(),
            },
        }
    }

    /// The label of an account, for the screen.
    pub fn account_label(&self, persona: Option<&str>) -> String {
        match persona {
            None => trs!("主帳號", "main").to_owned(),
            Some(id) => self
                .personas
                .iter()
                .find(|p| p.id == id)
                .map(|p| clean(&p.label))
                .unwrap_or_else(|| id.chars().take(8).collect()),
        }
    }

    /// Shows another account: the transcript and conversation are left for
    /// that account's own.
    pub fn switch(&mut self, to: Option<PersonaInfo>) {
        self.elsewhere.remove(&to.as_ref().map(|p| p.id.clone()));
        self.persona = to;
        self.mobile = self.persona.is_some() || self.main_mobile;
        self.chat = None;
        // Groups' unread counts stay: they are conversations everywhere.
        self.unread.retain(|k, _| k.starts_with('#'));
        self.contacts.clear();
        self.fast.clear();
        self.net.relays.clear();
        self.incoming_files.clear();
        let label = self.account_label(self.persona_id());
        self.lines(vec![commands::ok(match &self.persona {
            Some(_) => tr!(
                "── 現在使用虛擬身分「{label}」：聯絡人、訊息和邀請碼都屬於它，和主帳號互不相通 ──",
                "── now using persona \"{label}\": its contacts, messages and invites are its own, apart from your main account ──"
            ),
            None => trs!("── 回到主帳號 ──", "── back to your main account ──").to_owned(),
        })]);
    }

    /// An event of any account. Returns whether the shown contact list may
    /// have changed.
    pub fn tagged(&mut self, t: Tagged) -> bool {
        // Group conversations belong to no shown account: handled for every persona.
        if let Some(id) = t.persona.clone()
            && let AppEvent::Core(ev @ (Event::GroupMessage { .. } | Event::GroupFileReceived { .. })) = t.event
        {
            self.group_message(&id, ev);
            return false;
        }
        if t.persona.as_deref() == self.persona_id() {
            return self.app_event(t.event);
        }
        // Other news of a group, from a persona not shown: labelled with its group.
        if let Some(id) = t.persona.clone()
            && self.groups.contains_key(&id)
            && let AppEvent::Core(
                ev @ (Event::GroupUpdated { .. }
                | Event::GroupJoinRequest { .. }
                | Event::GroupProposed { .. }
                | Event::GroupBallot { .. }
                | Event::GroupProposalClosed { .. }
                | Event::GroupOffer { .. }
                | Event::GroupGap { .. }),
            ) = t.event
        {
            let key = self.group_key(&id);
            self.lines(vec![dim(tr!("── {key} ──", "── {key} ──"))]);
            self.event(ev);
            return false;
        }
        match t.event {
            // Tor and start-up belong to the whole device.
            ev @ (AppEvent::TorProgress { .. } | AppEvent::TorReady) if t.persona.is_none() => {
                self.app_event(ev);
            }
            AppEvent::Core(Event::MessageReceived { .. } | Event::FileReceived { .. }) => {
                let label = self.account_label(t.persona.as_deref());
                *self.elsewhere.entry(t.persona).or_default() += 1;
                self.flash = Some((
                    tr!("「{label}」有新訊息", "new message for \"{label}\""),
                    std::time::Instant::now(),
                ));
            }
            AppEvent::NetFailed(e) => {
                let label = self.account_label(t.persona.as_deref());
                self.error(tr!(
                    "「{label}」網路啟動失敗：{e}",
                    "\"{label}\": network failed to start: {e}"
                ));
            }
            _ => {}
        }
        false
    }

    /// Turns an event into transcript entries / status changes. Returns
    /// whether the contact list may have changed.
    pub fn app_event(&mut self, ev: AppEvent) -> bool {
        match ev {
            AppEvent::Core(e) => return self.event(e),
            AppEvent::TorProgress { pct, what } => self.net.tor = Tor::Starting(pct, what),
            AppEvent::TorReady => {
                self.net.tor = Tor::Ready;
                self.note(trs!(
                    "Tor 已就緒，正在發布 onion 服務（約 30–60 秒後別人才連得到）",
                    "Tor is ready; publishing the onion service (others can reach you in about 30–60 s)"
                ));
            }
            AppEvent::MailboxCreated { relay } => {
                let relay = clean(&relay);
                self.note(tr!("已在 relay {relay} 建立信箱", "created a mailbox on relay {relay}"))
            }
            AppEvent::Started => {
                self.net.started = true;
                self.note(if self.mobile {
                    trs!("網路已啟動（行動模式）", "network started (mobile mode)")
                } else {
                    trs!("網路已啟動（完整模式）", "network started (full mode)")
                });
            }
            AppEvent::NetFailed(e) => {
                if matches!(self.net.tor, Tor::Starting(..)) {
                    self.net.tor = Tor::Failed(e.clone());
                }
                self.error(tr!("網路啟動失敗：{e}", "network failed to start: {e}"));
            }
        }
        false
    }

    /// Takes over the network state of a daemon we attached to.
    pub fn set_net(&mut self, s: NetStatus) {
        self.net = Net {
            tor: match s.tor {
                TorState::Off => Tor::Off,
                TorState::Starting { pct, what } => Tor::Starting(pct, what),
                TorState::Ready => Tor::Ready,
                TorState::Failed(e) => Tor::Failed(e),
            },
            listening: s.listening,
            relays: s.relays,
            started: s.started,
        };
        if let Some(e) = s.error {
            self.error(tr!("網路啟動失敗：{e}", "network failed to start: {e}"));
        }
    }

    /// A persona's group was (re)loaded. When that persona is the one shown
    /// and no conversation is open, its group becomes the conversation.
    pub fn set_group(&mut self, persona: &str, g: Option<GroupInfo>) {
        let Some(info) = g else {
            self.groups.remove(persona);
            return;
        };
        let first = !self.groups.contains_key(persona);
        let member = info.state == GroupState::Member;
        self.groups.insert(persona.to_owned(), info);
        if member && self.persona_id() == Some(persona) && self.chat.is_none() {
            let key = self.group_key(persona);
            if first {
                let me = clean(&self.groups[persona].me);
                self.note(tr!(
                    "群組 {key}：直接輸入文字就會傳給所有成員（你在群組裡叫 {me}）。/group 看成員",
                    "group {key}: just type to write to every member (you are {me} there). /group lists them"
                ));
            }
            self.chat = Some(key);
        }
    }

    /// How a member of a persona's group appears: name and key fingerprint.
    pub fn member_label(&self, persona: &str, name: &str) -> String {
        let fp = self
            .groups
            .get(persona)
            .and_then(|g| g.members.iter().find(|m| m.name == name))
            .map(|m| m.fingerprint.clone())
            .unwrap_or_default();
        let name = clean(name);
        if fp.is_empty() { name } else { format!("{name} {fp}") }
    }

    /// A message or file in a persona's group: in its conversation, or
    /// counted as unread and shown with the group's name.
    fn group_message(&mut self, persona: &str, ev: Event) {
        let key = self.group_key(persona);
        let here = self.chat.as_deref() == Some(key.as_str());
        if !here {
            *self.unread.entry(key.clone()).or_default() += 1;
        }
        let who = |app: &Self, from: &str| {
            let m = app.member_label(persona, from);
            if here { m } else { format!("{key} · {m}") }
        };
        match ev {
            Event::GroupMessage {
                from,
                message_id,
                body,
                sent_at_ms,
            } => {
                let peer = who(self, &from);
                self.push(Entry::Msg {
                    time: sent_at_ms,
                    who: Who::Them,
                    peer,
                    body: clean(&body),
                    status: None,
                    id: Some(message_id),
                });
            }
            Event::GroupFileReceived {
                from,
                message_id,
                name,
                size,
                sent_at_ms,
            } => {
                let peer = who(self, &from);
                self.incoming_files.insert(message_id, (peer.clone(), name.clone()));
                self.push(Entry::Msg {
                    time: sent_at_ms,
                    who: Who::Them,
                    peer,
                    body: commands::file_label(&name, size),
                    status: None,
                    id: Some(message_id),
                });
            }
            _ => {}
        }
    }

    fn group_change(&mut self, c: GroupChange) {
        let line = match c {
            GroupChange::Joined { name } => {
                let name = clean(&name);
                tr!("{name} 加入了群組", "{name} joined the group")
            }
            GroupChange::Left { name } => {
                let name = clean(&name);
                tr!("{name} 離開了群組", "{name} left the group")
            }
            GroupChange::Removed { name } => {
                let name = clean(&name);
                tr!("{name} 已被移出群組", "{name} was removed from the group")
            }
            GroupChange::Muted { name, until_min } => {
                let name = clean(&name);
                let until = sealtor_app::fmt_time(until_min * 60_000);
                let until = &until[..5];
                tr!("{name} 被禁言到 {until}（UTC）", "{name} is muted until {until} (UTC)")
            }
            GroupChange::Unmuted { name } => {
                let name = clean(&name);
                tr!("{name} 解除禁言", "{name} is no longer muted")
            }
            GroupChange::Suspended { name, by } => {
                let (name, by) = (clean(&name), clean(&by));
                tr!(
                    "{name} 被 {by} 停權（7 天後正式移出）",
                    "{name} was suspended by {by} (removed for good after 7 days)"
                )
            }
            GroupChange::Reinstated { name } => {
                let name = clean(&name);
                tr!("{name} 已恢復", "{name} was reinstated")
            }
            GroupChange::Renamed { name } => {
                let name = clean(&name);
                tr!("群組改名為「{name}」", "the group is now called \"{name}\"")
            }
            GroupChange::Promoted { name } => {
                let name = clean(&name);
                tr!("投票通過：{name} 成為管理員", "by vote: {name} is now an admin")
            }
            GroupChange::Demoted { name } => {
                let name = clean(&name);
                tr!("投票通過：{name} 不再是管理員", "by vote: {name} is no longer an admin")
            }
            GroupChange::Frozen { name } => {
                let name = clean(&name);
                tr!(
                    "管理員 {name} 已被凍結：三分之一的成員支持撤換他，投票結束前他不能做任何管理操作，他做的停權也已撤銷",
                    "admin {name} is frozen: a third of the members support removing them, so until the vote ends they can do nothing, and their suspensions are undone"
                )
            }
            GroupChange::PolicyChanged => trs!(
                "投票通過：群組設定已變更（/group 查看）",
                "by vote: the group's settings changed (see /group)"
            )
            .to_owned(),
        };
        self.note(line);
    }

    /// Turns a core event into transcript entries / status changes.
    pub fn event(&mut self, ev: Event) -> bool {
        let mut contacts_changed = false;
        match ev {
            Event::Listening { address } => {
                self.note(tr!("開始接受連線：{address}", "accepting connections at {address}"));
                self.net.listening = Some(address);
            }
            Event::MessageReceived {
                from,
                message_id,
                body,
                sent_at_ms,
            } => {
                if self.chat.as_deref() != Some(from.as_str()) {
                    *self.unread.entry(from.clone()).or_default() += 1;
                }
                self.push(Entry::Msg {
                    time: sent_at_ms,
                    who: Who::Them,
                    peer: clean(&from),
                    body: clean(&body),
                    status: None,
                    id: Some(message_id),
                });
            }
            Event::MessageDelivered { message_id, .. } => self.set_status(message_id, Status::Delivered),
            Event::MessageRelayed { message_id, .. } => self.set_status(message_id, Status::Relayed),
            Event::RelayStatus { relay, reachable } => {
                if reachable {
                    self.note(tr!("relay {relay} 可連線", "relay {relay} is reachable"));
                } else {
                    self.warn(tr!("relay {relay} 無法連線", "relay {relay} is unreachable"));
                }
                self.net.relays.insert(relay, reachable);
            }
            Event::ContactAutoAdded { name } => {
                let name = clean(&name);
                self.note(tr!(
                    "{name} 接受了你的邀請，已加為聯絡人（尚未驗證：/verify {name}）",
                    "{name} accepted your invite and is now a contact (not verified yet: /verify {name})"
                ));
                contacts_changed = true;
            }
            Event::SentFromOtherDevice {
                to,
                message_id,
                body,
                sent_at_ms,
            } => self.push(Entry::Msg {
                time: sent_at_ms,
                who: Who::MyOtherDevice,
                peer: clean(&to),
                body: clean(&body),
                status: None,
                id: Some(message_id),
            }),
            Event::ContactSynced { name } => {
                let name = clean(&name);
                self.note(tr!(
                    "聯絡人 {name} 已從你的其他裝置同步過來",
                    "contact {name} synced from your other device"
                ));
                contacts_changed = true;
            }
            Event::ContactRemoved { name } => {
                let name = clean(&name);
                self.note(tr!(
                    "聯絡人 {name} 已在你的其他裝置上刪除",
                    "contact {name} was removed on your other device"
                ));
                if self.chat.as_deref() == Some(name.as_str()) {
                    self.chat = None;
                }
                contacts_changed = true;
            }
            Event::PersonaAdded { label, .. } => {
                let label = clean(&label);
                self.note(tr!(
                    "你的其他裝置建立了虛擬身分「{label}」，已加到本機，正在連結",
                    "your other device made the persona \"{label}\"; added here, linking"
                ));
            }
            Event::PersonaRemoved { label, .. } => {
                let label = clean(&label);
                self.note(tr!(
                    "虛擬身分「{label}」已在你的其他裝置上刪除，本機也一併刪除",
                    "the persona \"{label}\" was deleted on your other device, and here too"
                ));
            }
            Event::PersonaLinkRequested { .. } => {}
            // From `tagged` (every persona's groups), except in tests.
            ev @ (Event::GroupMessage { .. } | Event::GroupFileReceived { .. }) => {
                if let Some(id) = self.persona_id().map(str::to_owned) {
                    self.group_message(&id, ev);
                }
            }
            Event::GroupUpdated { changes } => {
                changes.into_iter().for_each(|c| self.group_change(c));
                contacts_changed = true;
            }
            Event::GroupJoinRequest { name } => {
                let name = clean(&name);
                self.warn(tr!(
                    "{name} 想加入群組：/group approve {name} 讓他加入，或 /group reject {name}",
                    "{name} wants to join: /group approve {name} lets them in, /group reject {name} does not"
                ));
            }
            Event::GroupProposed { proposal } => {
                let (by, id) = (clean(&proposal.proposer), proposal.id[..8].to_owned());
                let what = commands::motion_text(&proposal.motion);
                self.warn(tr!(
                    "{by} 提案：{what}。投票：/group vote {id} yes（資深成員可以 veto），/group proposals 看票數",
                    "{by} proposes: {what}. Vote: /group vote {id} yes (earlier members may veto); /group proposals shows the count"
                ));
            }
            Event::GroupBallot { id, voter, veto } => {
                let (voter, id) = (clean(&voter), id[..8].to_owned());
                self.note(if veto {
                    tr!(
                        "{voter} 否決了提案 {id}（現在需要六分之五同意）",
                        "{voter} vetoed proposal {id} (it now needs five-sixths)"
                    )
                } else {
                    tr!("{voter} 同意提案 {id}", "{voter} voted yes on proposal {id}")
                });
            }
            Event::GroupOffer { from, group, code } => {
                let (from, group) = (clean(&from), clean(&group));
                self.lines(vec![
                    commands::ok(tr!(
                        "{from} 用同一批成員開了新群組「{group}」並邀請你。要加入：/group join <下面的邀請碼> <你的名字>（會用新的虛擬身分）",
                        "{from} started a new group \"{group}\" with the same members and invites you. To join: /group join <the code below> <your name> (with a new persona)"
                    )),
                    commands::code(code),
                ]);
            }
            Event::RelayAccessRefused { relay, had_code } => {
                let relay = clean(&relay);
                self.warn(if had_code {
                    tr!(
                        "relay {relay} 拒絕了你的通行碼（可能已更換）。向營運者要新的，再用 /relay code {relay} <通行碼> 更新；其他 relay 照常運作",
                        "relay {relay} refused your access code (it may have changed). Ask its operator for the new one, then /relay code {relay} <code>; your other relays keep working"
                    )
                } else {
                    tr!(
                        "relay {relay} 是私人 relay，需要通行碼：/relay code {relay} <通行碼>",
                        "relay {relay} is private and needs an access code: /relay code {relay} <code>"
                    )
                });
            }
            Event::GroupGap { from, missing } => {
                let from = clean(&from);
                self.warn(tr!(
                    "{from} 的 {missing} 則群組訊息沒有送到你這裡（傳送途中遺失）",
                    "{missing} group message(s) from {from} never reached you (lost on the way)"
                ));
            }
            Event::GroupProposalClosed { id, .. } => {
                let id = id[..8].to_owned();
                self.note(tr!("提案 {id} 未通過", "proposal {id} did not pass"));
            }
            Event::GroupJoined { group } => {
                let group = clean(&group);
                self.note(tr!("你已加入群組「{group}」", "you are now in the group \"{group}\""));
                contacts_changed = true;
            }
            Event::Linked { account } => {
                self.note(tr!(
                    "本機已加入帳號 {account}，聯絡人與裝置同步中",
                    "this device joined account {account}; contacts and devices are syncing"
                ));
                self.primary = false;
                contacts_changed = true;
            }
            Event::FileReceived {
                from,
                message_id,
                name,
                size,
                sent_at_ms,
            } => {
                let from = clean(&from);
                if self.chat.as_deref() != Some(from.as_str()) {
                    *self.unread.entry(from.clone()).or_default() += 1;
                }
                self.incoming_files.insert(message_id, (from.clone(), name.clone()));
                self.push(Entry::Msg {
                    time: sent_at_ms,
                    who: Who::Them,
                    peer: from,
                    body: commands::file_label(&name, size),
                    status: None,
                    id: Some(message_id),
                });
            }
            Event::FileSentFromOtherDevice {
                to,
                message_id,
                name,
                size,
                sent_at_ms,
            } => self.push(Entry::Msg {
                time: sent_at_ms,
                who: Who::MyOtherDevice,
                peer: clean(&to),
                body: commands::file_label(&name, size),
                status: None,
                id: Some(message_id),
            }),
            Event::FileComplete { message_id, ok } => {
                let (from, name) = self
                    .incoming_files
                    .remove(&message_id)
                    .map(|(f, n)| (f, clean(&n)))
                    .unwrap_or_else(|| (tr!("對方", "your contact"), tr!("檔案", "a file")));
                if ok {
                    self.note(tr!(
                        "📎 {name}（來自 {from}）已收齊：/files 看編號，/save <編號> 儲存",
                        "📎 {name} (from {from}) has fully arrived: /files for its number, /save <n> to save it"
                    ));
                } else {
                    self.warn(tr!(
                        "{name}（來自 {from}）收到的內容與雜湊不符，已標記為損壞，無法儲存",
                        "{name} (from {from}) does not match its hash; marked as damaged and cannot be saved"
                    ));
                }
            }
            Event::Warning(w) => self.warn(w),
            Event::FastPath { contact, state } => {
                let c = clean(&contact);
                match state {
                    FastState::Open { path, remote } => {
                        let path = path.name();
                        self.note(tr!(
                            "⚡ 與 {c} 的快速通道已開啟：{path} 直連 {remote}（{c} 也看得到你的位址）",
                            "⚡ fast path to {c} open: {path} to {remote} ({c} sees your address too)"
                        ));
                        self.fast.insert(contact);
                    }
                    FastState::Closed => {
                        self.note(tr!(
                            "與 {c} 的快速通道已關閉，訊息改回走 Tor",
                            "fast path to {c} closed; messages go over Tor again"
                        ));
                        self.fast.remove(&contact);
                    }
                    FastState::Declined => self.note(tr!(
                        "{c} 不允許與你使用快速通道",
                        "{c} does not allow a fast path with you"
                    )),
                    FastState::Failed(e) => {
                        self.warn(tr!("與 {c} 的快速通道連不上：{e}", "fast path to {c} failed: {e}"))
                    }
                }
            }
        }
        contacts_changed
    }

    // ── input ────────────────────────────────────────────────────────────

    /// A click on screen row `y`: copies what is there, if anything.
    pub fn click(&mut self, y: u16) {
        let Some(text) = self.copy_rows.iter().find(|(r, _)| *r == y).map(|(_, t)| t.clone()) else {
            return;
        };
        let n = text.chars().count();
        self.flash = Some((tr!("已複製（{n} 字）", "copied ({n} chars)"), std::time::Instant::now()));
        self.clipboard = Some(text);
    }

    pub fn input_string(&self) -> String {
        self.input.iter().collect()
    }

    /// Completion candidates for the current input: `(replacement, label, help)`.
    pub fn completions(&self) -> Vec<(String, String, String)> {
        let text = self.input_string();
        if !text.starts_with('/') || self.cursor != self.input.len() {
            return Vec::new();
        }
        match text.split_once(' ') {
            None => COMMANDS
                .iter()
                .filter(|c| c.name.starts_with(&text))
                .map(|c| (c.name.to_owned(), c.usage().to_owned(), c.help().to_owned()))
                .collect(),
            Some((cmd, arg)) if !arg.contains(' ') => {
                let Some(c) = commands::find(cmd) else {
                    return Vec::new();
                };
                if c.arg != Arg::Contact {
                    return Vec::new();
                }
                let groups: Vec<String> = self.groups.keys().map(|id| self.group_key(id)).collect();
                self.contacts
                    .iter()
                    .chain(groups.iter().filter(|_| cmd == "/chat"))
                    .filter(|n| n.starts_with(arg) && n.as_str() != arg)
                    .map(|n| {
                        let unread = self
                            .unread
                            .get(n)
                            .map(|u| tr!("{u} 則未讀", "{u} unread"))
                            .unwrap_or_default();
                        (format!("{cmd} {n}"), n.clone(), unread)
                    })
                    .collect()
            }
            _ => Vec::new(),
        }
    }

    fn set_input(&mut self, s: &str) {
        self.input = s.chars().collect();
        self.cursor = self.input.len();
        self.popup_sel = 0;
    }

    pub fn paste(&mut self, s: &str) {
        // A file dropped into the terminal pastes its path: offer to send it.
        if self.input.is_empty() && self.chat.is_some() && !s.contains('\n') && sealtor_app::user_path(s).is_file() {
            self.set_input(&format!("/file {}", s.trim()));
            return;
        }
        // Pasted newlines would submit; a pasted code should stay one line.
        let s: String = s
            .chars()
            .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
            .collect();
        for c in s.chars().filter(|c| !c.is_control()) {
            self.input.insert(self.cursor, c);
            self.cursor += 1;
        }
        self.popup_sel = 0;
    }

    pub fn key(&mut self, k: KeyEvent, page: usize) -> Action {
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let completions = self.completions();
        match k.code {
            KeyCode::Char('c') | KeyCode::Char('d') if ctrl => return Action::Quit,
            KeyCode::Char('l') if ctrl => self.clear(),
            KeyCode::Char('u') if ctrl => self.set_input(""),
            KeyCode::Char('a') if ctrl => self.cursor = 0,
            KeyCode::Char('e') if ctrl => self.cursor = self.input.len(),
            KeyCode::Char(c) if !ctrl => {
                self.input.insert(self.cursor, c);
                self.cursor += 1;
                self.popup_sel = 0;
                self.history_pos = None;
            }
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.input.remove(self.cursor);
                self.popup_sel = 0;
            }
            KeyCode::Delete if self.cursor < self.input.len() => {
                self.input.remove(self.cursor);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End if self.input.is_empty() => self.scroll = 0,
            KeyCode::End => self.cursor = self.input.len(),
            KeyCode::PageUp => self.scroll += page.max(1),
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(page.max(1)),
            KeyCode::Esc => {
                if self.input.is_empty() {
                    self.scroll = 0;
                }
                self.set_input("");
            }
            KeyCode::Up if !completions.is_empty() => {
                self.popup_sel = (self.popup_sel + completions.len() - 1) % completions.len();
            }
            KeyCode::Down if !completions.is_empty() => {
                self.popup_sel = (self.popup_sel + 1) % completions.len();
            }
            KeyCode::Up => self.history_step(true),
            KeyCode::Down => self.history_step(false),
            KeyCode::Tab if !completions.is_empty() => {
                let (repl, ..) = &completions[self.popup_sel.min(completions.len() - 1)].clone();
                self.set_input(&format!("{repl} "));
            }
            KeyCode::Enter => {
                let text = self.input_string();
                let picked = completions
                    .get(self.popup_sel.min(completions.len().saturating_sub(1)))
                    .map(|(repl, ..)| repl.clone());
                let line = match picked {
                    // Typing a command name: a command typed in full runs as is;
                    // a partial one picks the highlighted entry, and stops there
                    // if that entry still needs arguments.
                    Some(repl) if !text.contains(' ') => {
                        if commands::find(&text).is_some() {
                            text
                        } else if commands::find(&repl).is_some_and(|c| c.usage().contains('<')) {
                            self.set_input(&format!("{repl} "));
                            return Action::None;
                        } else {
                            repl
                        }
                    }
                    // Typing a contact name: an exact name wins over the popup.
                    Some(_) if self.contacts.iter().any(|n| text.ends_with(&format!(" {n}"))) => text,
                    Some(repl) if repl.starts_with("/msg ") => {
                        self.set_input(&format!("{repl} "));
                        return Action::None;
                    }
                    Some(repl) => repl,
                    None => text,
                };
                self.set_input("");
                return self.submit(line.trim().to_owned());
            }
            _ => {}
        }
        Action::None
    }

    fn history_step(&mut self, back: bool) {
        if self.history.is_empty() {
            return;
        }
        let pos = match (self.history_pos, back) {
            (None, true) => self.history.len() - 1,
            (None, false) => return,
            (Some(p), true) => p.saturating_sub(1),
            (Some(p), false) if p + 1 >= self.history.len() => {
                self.history_pos = None;
                return self.set_input("");
            }
            (Some(p), false) => p + 1,
        };
        self.history_pos = Some(pos);
        let s = self.history[pos].clone();
        self.set_input(&s);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.scroll = 0;
    }

    fn submit(&mut self, line: String) -> Action {
        self.history_pos = None;
        if line.is_empty() {
            return Action::None;
        }
        if self.history.last() != Some(&line) {
            self.history.push(line.clone());
        }
        self.scroll = 0;
        if !line.starts_with('/') {
            return match self.chat.clone() {
                Some(to) => Action::Send { to, text: line },
                None => {
                    self.error(trs!(
                        "還沒選擇對話對象：先 /chat <名字>，或用 /msg <名字> <文字>",
                        "no conversation selected: /chat <name> first, or /msg <name> <text>"
                    ));
                    Action::None
                }
            };
        }
        // Don't echo commands whose arguments are secrets.
        let cmd = line.split(' ').next().unwrap_or_default();
        if cmd == "/recover" {
            self.push(Entry::Input("/recover ••••".into()));
        } else {
            self.push(Entry::Input(shorten_codes(&line)));
        }
        match cmd {
            "/quit" | "/exit" | "/q" => Action::Quit,
            "/help" | "/?" => {
                self.lines(commands::help());
                Action::None
            }
            "/clear" => {
                self.clear();
                Action::None
            }
            "/chat" if line.trim() == "/chat" => {
                match self.chat.take() {
                    Some(n) => self.note(tr!("已離開與 {n} 的對話", "left the conversation with {n}")),
                    None => self.note(trs!("用法：/chat <名字>", "usage: /chat <name>")),
                }
                Action::None
            }
            "/status" => {
                self.status();
                Action::None
            }
            "/lang" => {
                match line.split_whitespace().nth(1).and_then(crate::i18n::parse) {
                    Some(l) => {
                        crate::i18n::set(l);
                        self.note(trs!("介面語言：中文", "interface language: English"));
                    }
                    None => self.note(trs!("用法：/lang <en|zh>", "usage: /lang <en|zh>")),
                }
                Action::None
            }
            _ => Action::Run(line),
        }
    }

    fn status(&mut self) {
        use commands::kv;
        let tor = match &self.net.tor {
            Tor::Off => tr!("未使用（TCP 開發模式）", "not used (TCP development mode)"),
            Tor::Starting(p, what) => tr!("啟動中 {p}%：{what}", "starting {p}%: {what}"),
            Tor::Ready => tr!("已就緒", "ready"),
            Tor::Failed(e) => tr!("失敗：{e}", "failed: {e}"),
        };
        let mut lines = vec![
            kv(
                trs!("裝置", "device"),
                format!(
                    "{} ({})",
                    self.device,
                    if self.primary {
                        trs!("主裝置", "primary")
                    } else {
                        trs!("已連結裝置", "linked device")
                    }
                ),
                8,
            ),
            kv(
                trs!("模式", "mode"),
                if self.mobile {
                    trs!(
                        "行動（不接受直連，只用 relay）",
                        "mobile (no direct connections, relays only)"
                    )
                } else {
                    trs!("完整（onion 直連 + relay）", "full (direct onion + relays)")
                },
                8,
            ),
            kv("Tor", tor, 8),
            kv(
                "onion",
                self.net.listening.clone().unwrap_or_else(|| {
                    if self.mobile {
                        tr!("無（行動模式）", "none (mobile mode)")
                    } else {
                        tr!("發布中…", "publishing…")
                    }
                }),
                8,
            ),
        ];
        if self.net.relays.is_empty() {
            lines.push(kv(
                "relay",
                trs!("尚無狀態（/relay 列出設定）", "no status yet (/relay lists them)"),
                8,
            ));
        }
        for (r, ok) in &self.net.relays {
            lines.push(Line::from(vec![
                Span::styled("relay     ", Style::new().fg(Color::DarkGray)),
                Span::styled(
                    if *ok { "● " } else { "○ " },
                    Style::new().fg(if *ok { Color::Green } else { Color::Red }),
                ),
                Span::raw(r.clone()),
            ]));
        }
        self.lines(lines);
    }
}

/// Shortens long tokens (invites, link codes) in the echoed input.
fn shorten_codes(line: &str) -> String {
    line.split(' ')
        .map(|w| {
            let n = w.chars().count();
            if n > 48 {
                let head: String = w.chars().take(20).collect();
                tr!("{head}…（{n} 字）", "{head}… ({n} chars)")
            } else {
                w.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::crossterm::event::KeyEvent;

    fn typed(app: &mut App, s: &str) -> Action {
        let mut last = Action::None;
        for c in s.chars() {
            last = app.key(KeyEvent::from(KeyCode::Char(c)), 10);
        }
        last
    }

    fn enter(app: &mut App) -> Action {
        app.key(KeyEvent::from(KeyCode::Enter), 10)
    }

    fn app() -> App {
        let mut a = App::new("me".into(), true, false);
        a.contacts = vec!["bob".into(), "bobby".into(), "carol".into()];
        a
    }

    #[test]
    fn group_messages_and_changes() {
        use sealtor_api::MemberInfo;
        let mut a = app();
        let member = |name: &str, fp: &str| MemberInfo {
            name: name.into(),
            fingerprint: fp.into(),
            admin: false,
            me: false,
            muted_until_ms: None,
            suspended: false,
            leaving: false,
        };
        a.personas = vec![PersonaInfo {
            id: "c1".into(),
            label: "club".into(),
        }];
        a.set_group(
            "c1",
            Some(GroupInfo {
                name: "Book club".into(),
                state: GroupState::Member,
                transport: Default::default(),
                direct: false,
                policy: Default::default(),
                me: "ann".into(),
                version: 3,
                members: vec![member("ann", "🦊"), member("bob", "🐢")],
                requests: vec![],
            }),
        );
        // From the main account, the group is a conversation like a contact.
        assert!(a.chat.is_none(), "not opened by itself while the main account is shown");
        assert_eq!(a.group_of("#club").as_deref(), Some("c1"));
        assert_eq!(a.group_of("bob"), None);
        let msg = |from: &str| Tagged {
            persona: Some("c1".into()),
            event: AppEvent::Core(Event::GroupMessage {
                from: from.into(),
                message_id: Uuid::new_v4(),
                body: "hi".into(),
                sent_at_ms: 0,
            }),
        };
        // Elsewhere: counted under the group and labelled with it.
        a.tagged(msg("bob"));
        assert_eq!(a.unread.get("#club"), Some(&1));
        assert!(a.elsewhere.is_empty(), "a group is not \"another account\"");
        assert!(matches!(a.entries.last(), Some(Entry::Msg { peer, .. }) if peer == "#club · bob 🐢"));

        // Opened: the persona that speaks is said, then text goes to the group.
        let before = a.entries.len();
        a.apply(Out::Chat("#club".into()));
        assert_eq!(a.entries.len(), before + 1, "who speaks now");
        assert!(a.unread.is_empty());
        assert_eq!(a.chat_group().as_deref(), Some("c1"));
        a.tagged(msg("bob"));
        assert!(matches!(a.entries.last(), Some(Entry::Msg { peer, .. }) if peer == "bob 🐢"));
        assert!(matches!(typed(&mut a, "hello"), Action::None));
        assert!(matches!(enter(&mut a), Action::Send { to, .. } if to == "#club"));
        // Back to a contact of the main account: said again.
        let before = a.entries.len();
        a.apply(Out::Chat("carol".into()));
        assert_eq!(a.entries.len(), before + 1);

        // Group news from a persona not shown is labelled too.
        let before = a.entries.len();
        a.tagged(Tagged {
            persona: Some("c1".into()),
            event: AppEvent::Core(Event::GroupJoinRequest { name: "dee".into() }),
        });
        assert_eq!(a.entries.len(), before + 2);
        // `/chat #` completes groups.
        a.set_input("/chat #c");
        assert!(a.completions().iter().any(|(r, ..)| r == "/chat #club"));
    }

    #[test]
    fn events_of_other_accounts_only_count() {
        let mut a = app();
        let club = PersonaInfo {
            id: "c1".into(),
            label: "club".into(),
        };
        a.personas = vec![club.clone()];
        let msg = |body: &str| {
            AppEvent::Core(Event::MessageReceived {
                from: "x".into(),
                message_id: Uuid::new_v4(),
                body: body.into(),
                sent_at_ms: 0,
            })
        };
        let tag = |p: Option<&str>, event| Tagged {
            persona: p.map(str::to_owned),
            event,
        };
        let shown = a.entries.len();

        // On the main account, a persona's message is only counted.
        a.tagged(tag(Some("c1"), msg("secret")));
        assert_eq!(a.entries.len(), shown);
        assert_eq!(a.elsewhere.get(&Some("c1".into())), Some(&1));
        assert_eq!(a.account_label(Some("c1")), "club");

        // Switching shows the persona's own state.
        a.chat = Some("bob".into());
        a.switch(Some(club));
        assert_eq!(a.persona.as_ref().map(|p| p.label.as_str()), Some("club"));
        assert!(a.elsewhere.is_empty());
        assert!(a.chat.is_none() && a.contacts.is_empty());
        assert!(a.mobile, "personas have relay mailboxes only");

        // Now the main account's messages are the other ones; Tor is shared.
        a.tagged(tag(None, msg("main")));
        assert_eq!(a.elsewhere.get(&None), Some(&1));
        a.tagged(tag(None, AppEvent::TorReady));
        assert!(matches!(a.net.tor, Tor::Ready));
        let before = a.entries.len();
        a.tagged(tag(Some("c1"), msg("for the persona")));
        assert_eq!(a.entries.len(), before + 1);

        a.switch(None);
        assert!(a.persona.is_none() && !a.mobile);
        assert!(a.elsewhere.is_empty());
    }

    #[test]
    fn partial_command_completes_before_running() {
        let mut a = app();
        typed(&mut a, "/ve");
        assert!(matches!(enter(&mut a), Action::None));
        assert_eq!(a.input_string(), "/verify ");
        // A command without arguments runs straight away.
        let mut a = app();
        typed(&mut a, "/cont");
        assert!(matches!(enter(&mut a), Action::Run(l) if l == "/contacts"));
    }

    #[test]
    fn contact_completion_and_exact_names() {
        let mut a = app();
        typed(&mut a, "/chat bo");
        assert_eq!(a.completions().len(), 2);
        a.key(KeyEvent::from(KeyCode::Down), 10);
        assert!(matches!(enter(&mut a), Action::Run(l) if l == "/chat bobby"));
        // "bob" typed in full wins over "bobby" in the popup.
        let mut a = app();
        typed(&mut a, "/info bob");
        assert!(matches!(enter(&mut a), Action::Run(l) if l == "/info bob"));
        // /msg stops after the name so the text can be typed.
        let mut a = app();
        typed(&mut a, "/msg ca");
        assert!(matches!(enter(&mut a), Action::None));
        assert_eq!(a.input_string(), "/msg carol ");
    }

    #[test]
    fn plain_text_goes_to_the_open_chat() {
        let mut a = app();
        typed(&mut a, "hi");
        assert!(matches!(enter(&mut a), Action::None), "no chat open yet");
        a.apply(Out::Chat("bob".into()));
        typed(&mut a, "hi there");
        assert!(matches!(enter(&mut a), Action::Send { to, text } if to == "bob" && text == "hi there"));
    }

    #[test]
    fn delivery_status_that_arrives_first_is_kept() {
        let mut a = app();
        let id = Uuid::new_v4();
        a.set_status(id, Status::Delivered);
        a.push(Entry::Msg {
            time: 0,
            who: Who::Me,
            peer: "bob".into(),
            body: "x".into(),
            status: Some(Status::Pending),
            id: Some(id),
        });
        assert!(matches!(
            a.entries.last(),
            Some(Entry::Msg {
                status: Some(Status::Delivered),
                ..
            })
        ));
    }

    #[test]
    fn dropped_file_becomes_a_file_command() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a b.txt");
        std::fs::write(&path, b"x").unwrap();
        let pasted = format!("'{}'", path.display());
        let mut a = app();
        a.paste(&pasted);
        assert_eq!(a.input_string(), pasted, "no chat open: pasted as is");
        let mut a = app();
        a.apply(Out::Chat("bob".into()));
        a.paste(&pasted);
        assert_eq!(a.input_string(), format!("/file {pasted}"));
        assert!(matches!(enter(&mut a), Action::Run(l) if l == format!("/file {pasted}")));
    }

    #[test]
    fn attaching_takes_over_the_daemon_network_state() {
        let mut a = App::new("me".into(), true, false);
        let mut s = NetStatus {
            tor: TorState::Ready,
            started: true,
            listening: Some("x.onion:7000".into()),
            ..Default::default()
        };
        s.relays.insert("r:7100".into(), true);
        a.set_net(s);
        assert!(matches!(a.net.tor, Tor::Ready));
        assert!(a.net.started);
        assert_eq!(a.net.listening.as_deref(), Some("x.onion:7000"));
        assert_eq!(a.net.relays.get("r:7100"), Some(&true));

        // Start-up progress arrives as events, like in process.
        assert!(!a.app_event(AppEvent::TorProgress {
            pct: 50,
            what: "x".into()
        }));
        assert!(matches!(a.net.tor, Tor::Starting(50, _)));
    }

    #[test]
    fn file_events_show_in_the_transcript() {
        let mut a = app();
        let id = Uuid::new_v4();
        a.event(Event::FileReceived {
            from: "carol".into(),
            message_id: id,
            name: "a.pdf".into(),
            size: 2048,
            sent_at_ms: 0,
        });
        assert_eq!(a.unread.get("carol"), Some(&1));
        assert!(matches!(a.entries.last(), Some(Entry::Msg { body, .. }) if body == "📎 a.pdf（2.0 KB）"));
        a.event(Event::FileComplete {
            message_id: id,
            ok: true,
        });
        assert!(a.incoming_files.is_empty());
    }

    #[test]
    fn unread_counts_and_secret_echo() {
        let mut a = app();
        a.event(Event::MessageReceived {
            from: "carol".into(),
            message_id: Uuid::new_v4(),
            body: "yo".into(),
            sent_at_ms: 0,
        });
        assert_eq!(a.unread.get("carol"), Some(&1));
        a.apply(Out::Chat("carol".into()));
        assert!(a.unread.is_empty());
        typed(&mut a, "/recover word word word");
        enter(&mut a);
        assert!(
            a.entries
                .iter()
                .any(|e| matches!(e, Entry::Input(s) if s == "/recover ••••"))
        );
        assert_eq!(
            shorten_codes(&format!("/add {} bob", "x".repeat(60))),
            format!("/add {}…（60 字） bob", "x".repeat(20))
        );
    }
}
