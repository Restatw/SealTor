//! Sealing outgoing and opening incoming messages.
//!
//! Both run inside one database transaction (see `Store::atomic`), so the Olm
//! ratchet state and the message it protects are always persisted together:
//! - seal: advance ratchet → save session → cache the ciphertext in the outbox,
//!   *before* anything is sent (a crash can never reuse a message key);
//! - open: decrypt → authenticate → authorize → save session + message.
//!
//! Who may talk to us:
//! - a known device, on a session we hold, or on a new session whose identity
//!   key matches what that device signed;
//! - a new device of a known account (a contact, or our own account) if its
//!   cert is signed by that account key *and* it is on the account's newest
//!   signed device list;
//! - an unknown account only with a valid one-time invite token of ours;
//! - while this device waits to be linked: the primary device of the account
//!   it is joining, presenting the token from our link code.
//!
//! Our own other devices are stored like a contact (the hidden "self" row), so
//! sessions, routes and the outbox work the same for them. Only they may send
//! sync messages (sent-message copies, contact changes).

use crate::files;
use crate::invite::{contact_device, list_covers, mailboxes_of};
use crate::payload::{ContactSync, Content, DeviceInfo, FileOffer, Intro, Link, Payload};
use crate::{CoreError, Event, Identity, Inner};
use sealtor_crypto::{DeviceBundle, DeviceCert, DeviceKey, DeviceList, OlmAccount, OlmCiphertext, OlmSession};
use sealtor_proto::{AccountId, DeviceId, Routes, Sealed};
use sealtor_storage::{
    Contact, ContactDevice, FileStatus, MessageKind, MessageState, OutboxItem, Store, StoredMessage,
};
use std::sync::Arc;
use uuid::Uuid;

type Result<T> = std::result::Result<T, CoreError>;

/// Our routes as currently stored (address only ever set in full mode).
pub(crate) fn current_routes(s: &Store) -> Result<Routes> {
    let (version, address) = s.local_routes()?;
    Ok(Routes {
        version,
        address,
        mailboxes: s
            .my_mailboxes()?
            .into_iter()
            .filter(|m| m.retired_at_ms.is_none())
            .map(|m| (m.relay_address, m.mailbox_id))
            .collect(),
    })
}

/// Our account's newest device list.
pub(crate) fn own_list(s: &Store) -> Result<DeviceList> {
    s.self_contact()?
        .and_then(|c| c.device_list)
        .map(|b| DeviceList::from_bytes(&b))
        .transpose()?
        .ok_or_else(|| CoreError::Internal("own device list missing".into()))
}

/// Ids of our own *other* devices.
pub(crate) fn own_devices(s: &Store) -> Result<Vec<DeviceId>> {
    Ok(s.self_contact()?
        .map(|c| c.devices.iter().map(|d| d.device_id).collect())
        .unwrap_or_default())
}

/// Queues a control message to `targets` (devices of `account`).
pub(crate) fn queue_control(
    s: &mut Store,
    inner: &Inner,
    account: &AccountId,
    targets: &[DeviceId],
    content: &Content,
    now: u64,
) -> Result<()> {
    if targets.is_empty() {
        return Ok(());
    }
    let me = inner.me();
    let body = postcard::to_stdvec(content)?;
    let hlc = inner.hlc.lock().unwrap().tick(now);
    s.insert_outgoing(
        MessageKind::Control,
        Uuid::new_v4(),
        account,
        &me.account_id,
        &me.device_id,
        &body,
        now,
        hlc,
        targets,
    )?;
    Ok(())
}

/// Queues our routes to `targets` (devices of `account`). To a device that
/// does not know us yet, this is also our introduction.
pub(crate) fn queue_routes(
    s: &mut Store,
    inner: &Inner,
    account: &AccountId,
    targets: &[DeviceId],
    now: u64,
) -> Result<()> {
    let routes = Content::Routes(current_routes(s)?);
    queue_control(s, inner, account, targets, &routes, now)
}

fn routes_of(d: &ContactDevice) -> Routes {
    Routes {
        version: d.routes_version,
        address: d.address.clone(),
        mailboxes: d
            .mailboxes
            .iter()
            .map(|m| (m.relay_address.clone(), m.mailbox_id))
            .collect(),
    }
}

/// What we can forward about a device: only if we hold its valid signed bundle.
pub(crate) fn device_info(d: &ContactDevice) -> Option<DeviceInfo> {
    let bundle = DeviceBundle::from_bytes(d.bundle.as_ref()?).ok()?;
    if bundle.verify().is_err() || bundle.cert.to_bytes().ok()? != d.device_cert {
        return None;
    }
    Some(DeviceInfo {
        bundle,
        routes: routes_of(d),
        intro_token: d.intro_token,
    })
}

pub(crate) fn stored_list(c: &Contact) -> Option<DeviceList> {
    c.device_list.as_deref().and_then(|b| DeviceList::from_bytes(b).ok())
}

/// The full account public key of a known account.
pub(crate) fn account_pub_of(c: &Contact) -> Option<[u8; 32]> {
    stored_list(c).map(|l| l.account_pub).or_else(|| {
        c.devices
            .iter()
            .find_map(|d| DeviceCert::from_bytes(&d.device_cert).ok().map(|c| c.account_pub))
    })
}

/// Sends our current view of contact `account` to our own other devices
/// (or just to `only`).
pub(crate) fn sync_contact(
    s: &mut Store,
    inner: &Inner,
    account: &AccountId,
    only: Option<DeviceId>,
    now: u64,
) -> Result<()> {
    let Some(c) = s.contact_by_account(account)? else {
        return Ok(());
    };
    if c.is_self {
        return Ok(());
    }
    let targets = match only {
        Some(d) => vec![d],
        None => own_devices(s)?,
    };
    let sync = Content::Contact(ContactSync {
        account: c.account_id,
        name: c.name.clone(),
        verified: c.verified,
        list: stored_list(&c),
        devices: c.devices.iter().filter_map(device_info).collect(),
    });
    let me = inner.me().account_id;
    queue_control(s, inner, &me, &targets, &sync, now)
}

/// Stores `list` as `account`'s device list if it is valid and newer, and
/// forgets that account's devices that are not on it. Returns the removed
/// devices, or `None` if the list was not applied.
pub(crate) fn apply_device_list(
    s: &mut Store,
    account: &AccountId,
    account_pub: &[u8; 32],
    list: &DeviceList,
) -> Result<Option<Vec<DeviceId>>> {
    if list.account_pub != *account_pub || list.verify().is_err() {
        return Ok(None);
    }
    if !s.set_device_list(account, list.version, &list.to_bytes()?)? {
        return Ok(None);
    }
    let Some(c) = s.contact_by_account(account)? else {
        return Ok(Some(vec![]));
    };
    let gone: Vec<DeviceId> = c
        .devices
        .iter()
        .filter(|d| !DeviceCert::from_bytes(&d.device_cert).is_ok_and(|cert| list.contains(&cert.device_pub)))
        .map(|d| d.device_id)
        .collect();
    s.remove_contact_devices(&gone)?;
    Ok(Some(gone))
}

/// One outbox item, encrypted for its device and ready to go out.
pub(crate) enum Ready {
    /// The Olm-encrypted inner message and the recipient device key. Every
    /// call to [`Ready::envelope`] wraps it in a fresh sealed-sender envelope.
    Inner { inner: Vec<u8>, recipient: [u8; 32] },
    /// An envelope cached before schema v11, sent unchanged.
    Envelope(Vec<u8>),
}

impl Ready {
    /// A sealed-sender envelope: the frame payload and the relay blob alike.
    /// Each call uses a new ephemeral key, so the copies of one message in
    /// several mailboxes (or several attempts) share no bytes.
    pub(crate) fn envelope(&self) -> Result<Vec<u8>> {
        match self {
            Ready::Inner { inner, recipient } => Ok(sealtor_crypto::seal_envelope(recipient, inner)?),
            Ready::Envelope(e) => Ok(e.clone()),
        }
    }
}

/// The ready form of an outbox item: the cached Olm ciphertext if there is
/// one (so retries never advance the ratchet), otherwise encrypts it now.
pub(crate) fn prepare(s: &mut Store, inner: &Inner, item: &OutboxItem, now: u64) -> Result<Ready> {
    if let Some(olm_inner) = &item.olm_inner {
        return Ok(Ready::Inner {
            inner: olm_inner.clone(),
            recipient: recipient_key(s, &item.target_device)?,
        });
    }
    if let Some(envelope) = &item.sealed {
        return Ok(Ready::Envelope(envelope.clone()));
    }
    s.atomic(|s| seal(s, inner, item, now))
}

fn recipient_key(s: &Store, dev_id: &[u8; 16]) -> Result<[u8; 32]> {
    let (_, dev) = s
        .contact_device(dev_id)?
        .ok_or_else(|| CoreError::Internal("outbox target vanished".into()))?;
    Ok(DeviceCert::from_bytes(&dev.device_cert)?.device_pub)
}

/// Encrypts one outbox item for its device and caches the Olm ciphertext.
pub(crate) fn seal(s: &mut Store, inner: &Inner, item: &OutboxItem, now: u64) -> Result<Ready> {
    let me = inner.me();
    let dev_id = item.target_device;
    let (dev_account, dev) = s
        .contact_device(&dev_id)?
        .ok_or_else(|| CoreError::Internal("outbox target vanished".into()))?;
    let mut session = match s.olm_sessions(&dev_id)?.into_iter().next() {
        Some((_, pickle)) => OlmSession::from_pickle(&pickle)?,
        None => {
            let (Some(ik), Some(fb)) = (dev.olm_identity, dev.olm_fallback) else {
                return Err(CoreError::NoKeys);
            };
            OlmAccount::from_pickle(&s.olm_account()?)?.outbound(&ik, &fb)?
        }
    };
    let m = &item.message;
    let content = match m.kind {
        MessageKind::Text if let Some(c) = crate::group_ops::outgoing_text(s, inner, m, &dev_account)? => c,
        MessageKind::Text => {
            let text = String::from_utf8_lossy(&m.body).into_owned();
            if dev_account == me.account_id {
                Content::SentText {
                    peer: m.peer_account,
                    text,
                }
            } else {
                Content::Text(text)
            }
        }
        MessageKind::Control => postcard::from_bytes(&m.body)?,
        MessageKind::File if let Some(c) = crate::group_ops::outgoing_file(s, inner, m, &dev_account)? => c,
        MessageKind::File => {
            let file_id = file_id_of(&m.body)?;
            let meta = s
                .file(&m.sender_account, &file_id)?
                .and_then(|f| f.meta)
                .ok_or_else(|| CoreError::Internal("file to send vanished".into()))?;
            let file = FileOffer {
                file_id,
                name: meta.name,
                size: meta.size,
                sha256: meta.sha256,
                chunks: meta.chunks,
            };
            if dev_account == me.account_id {
                Content::SentFile {
                    peer: m.peer_account,
                    file,
                }
            } else {
                Content::File(file)
            }
        }
        MessageKind::FileChunk => {
            let file_id = file_id_of(&m.body)?;
            let index = m
                .body
                .get(16..20)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_be_bytes)
                .ok_or_else(|| CoreError::Internal("bad chunk reference".into()))?;
            let data = s
                .file_chunk(&m.sender_account, &file_id, index)?
                .ok_or_else(|| CoreError::Internal("file chunk to send vanished".into()))?;
            Content::FileChunk { file_id, index, data }
        }
    };
    let intro = if session.confirmed() && !dev.send_intro {
        None
    } else {
        Some(Intro {
            bundle: me.bundle.clone(),
            list: own_list(s)?,
            token: dev.intro_token,
            routes: current_routes(s)?,
        })
    };
    if dev.send_intro {
        s.set_send_intro(&dev_id, false)?;
    }
    // Personas show others only whole minutes (docs/GROUPS.md §3).
    let (sent_at_ms, hlc) = if inner.persona {
        crate::persona::coarse_time(m.sent_at_ms, m.counter)
    } else {
        (m.sent_at_ms, m.hlc)
    };
    let payload = Payload {
        message_id: m.message_id,
        sender_account: me.account_id,
        counter: m.counter,
        sent_at_ms,
        hlc,
        intro,
        content,
    };
    let (kind, ciphertext) = session.encrypt(&postcard::to_stdvec(&payload)?)?.to_parts();
    s.save_olm_session(&dev_id, &session.session_id(), &session.to_pickle()?, now)?;
    let inner_bytes = postcard::to_stdvec(&Sealed {
        message_id: m.message_id,
        sender_device: me.device_id,
        recipient_device: dev_id,
        kind,
        ciphertext,
    })?;
    let recipient = DeviceCert::from_bytes(&dev.device_cert)?.device_pub;
    if inner_bytes.len() > sealtor_crypto::MAX_SEALED_PLAINTEXT {
        return Err(sealtor_crypto::CryptoError::TooLarge.into());
    }
    s.set_outbox_inner(&m.message_id, &dev_id, &inner_bytes)?;
    Ok(Ready::Inner {
        inner: inner_bytes,
        recipient,
    })
}

fn file_id_of(body: &[u8]) -> Result<[u8; 16]> {
    body.get(..16)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| CoreError::Internal("bad file reference".into()))
}

/// Removes the sealed-sender envelope. `None`: not for us, or garbage.
pub(crate) fn unseal(inner: &Inner, envelope: &[u8]) -> Option<Sealed> {
    let bytes = sealtor_crypto::open_envelope(&inner.device_key, envelope).ok()?;
    postcard::from_bytes(&bytes).ok()
}

pub(crate) enum Opened {
    /// Already stored earlier (redelivery); just acknowledge it.
    Duplicate,
    Accepted {
        /// Events to show once the transaction is committed.
        events: Vec<Event>,
        /// A new user-visible message arrived.
        new_text: bool,
        /// Rotate our routes (a contact was removed on another device).
        rotate: bool,
    },
}

/// Contact names come from the remote device name: keep them to one safe token.
fn contact_name_from(device_name: &str) -> String {
    let s: String = device_name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(32)
        .collect();
    if s.trim_matches('-').is_empty() {
        "peer".into()
    } else {
        s
    }
}

fn check_intro(intro: &Intro, sender_device: &DeviceId, sender_account: &AccountId) -> std::result::Result<(), String> {
    intro.bundle.verify().map_err(|_| "invalid device bundle")?;
    let cert = &intro.bundle.cert;
    if cert.device_id().ok() != Some(*sender_device) {
        return Err("bundle belongs to another device".into());
    }
    if cert.account_id().ok() != Some(*sender_account) {
        return Err("bundle belongs to another account".into());
    }
    if !list_covers(&intro.list, &intro.bundle) {
        return Err("device is not on its account's device list".into());
    }
    Ok(())
}

/// What decrypting produced, before authorization.
struct Decrypted {
    session: OlmSession,
    /// Updated Olm account, if a new inbound session was created.
    account: Option<OlmAccount>,
    /// Identity key the sender proved, for a new session.
    new_session_key: Option<[u8; 32]>,
    payload: Payload,
}

/// Decrypts and authorizes one incoming message, storing it on success.
/// `Ok(Err(reason))` = refused for good (nothing was written).
pub(crate) fn open(
    s: &mut Store,
    inner: &Inner,
    sealed: &Sealed,
    now: u64,
) -> Result<std::result::Result<Opened, String>> {
    macro_rules! refuse {
        ($($t:tt)*) => { return Ok(Err(format!($($t)*))) };
    }
    let me = inner.me();
    let sender = sealed.sender_device;
    if sealed.recipient_device != me.device_id || sender == me.device_id {
        refuse!("not addressed to this device");
    }
    if let Some(stored_sender) = s.message_sender(&sealed.message_id)? {
        if stored_sender == sender {
            return Ok(Ok(Opened::Duplicate));
        }
        refuse!("message id already used");
    }
    let Ok(ct) = OlmCiphertext::from_parts(sealed.kind, &sealed.ciphertext) else {
        refuse!("malformed ciphertext");
    };
    let known = s.contact_device(&sender)?;
    let pre_key = ct.pre_key_info();

    // 1. A session we already share with this device.
    let mut opened: Option<(OlmSession, Vec<u8>)> = None;
    if known.is_some() {
        for (sid, pickle) in s.olm_sessions(&sender)? {
            if pre_key.as_ref().is_some_and(|(psid, _)| *psid != sid) {
                continue;
            }
            let mut session = OlmSession::from_pickle(&pickle)?;
            if let Ok(pt) = session.decrypt(&ct) {
                opened = Some((session, pt));
                break;
            }
        }
    }
    // 2. Otherwise a new session from a pre-key message. Decrypting proves the
    //    sender holds the identity key in it; whether we trust that key is checked below.
    let mut new_account = None;
    let mut new_session_key = None;
    let (session, plaintext) = match opened {
        Some(x) => x,
        None => {
            let Some((_, ik)) = pre_key else {
                refuse!("no session with this sender");
            };
            let mut account = OlmAccount::from_pickle(&s.olm_account()?)?;
            let Ok(r) = account.inbound(&ct) else {
                refuse!("cannot decrypt");
            };
            new_account = Some(account);
            new_session_key = Some(ik);
            r
        }
    };

    let Ok(payload) = postcard::from_bytes::<Payload>(&plaintext) else {
        refuse!("malformed payload");
    };
    if payload.message_id != sealed.message_id {
        refuse!("header does not match payload");
    }
    let account = payload.sender_account;
    if let Some(intro) = &payload.intro
        && let Err(why) = check_intro(intro, &sender, &account)
    {
        refuse!("{why}");
    }
    let d = Decrypted {
        session,
        account: new_account,
        new_session_key,
        payload,
    };
    if let Content::Link(link) = &d.payload.content {
        if known.is_some() || account == me.account_id {
            refuse!("unexpected link message");
        }
        let link = link.clone();
        return accept_link(s, inner, &me, sender, link, d, now);
    }
    accept(s, inner, &me, sender, known, d, now)
}

fn accept(
    s: &mut Store,
    inner: &Inner,
    me: &Identity,
    sender: DeviceId,
    known: Option<(AccountId, ContactDevice)>,
    d: Decrypted,
    now: u64,
) -> Result<std::result::Result<Opened, String>> {
    macro_rules! refuse {
        ($($t:tt)*) => { return Ok(Err(format!($($t)*))) };
    }
    let payload = &d.payload;
    let account = payload.sender_account;
    let is_self = account == me.account_id;
    let row = s.contact_by_account(&account)?;

    // 3. Authorization. No writes above this point; only writes below.
    let mut new_contact = false;
    // A group member's name in the roster, when that is what let it in.
    let mut member_name = None;
    let mut devices_changed = false;
    let account_pub = match (&known, &payload.intro) {
        (Some((known_account, dev)), intro) => {
            if *known_account != account {
                refuse!("sender account mismatch");
            }
            let stored = DeviceCert::from_bytes(&dev.device_cert)?;
            if let Some(intro) = intro {
                if stored.device_pub != intro.bundle.cert.device_pub
                    || stored.account_pub != intro.bundle.cert.account_pub
                {
                    refuse!("introduction does not match the known device");
                }
                devices_changed |= dev.bundle.is_none();
            }
            if let Some(ik) = d.new_session_key {
                let trusted = intro.as_ref().map(|i| i.bundle.olm_identity).or(dev.olm_identity);
                if trusted != Some(ik) {
                    refuse!("new session with an untrusted identity key");
                }
            }
            if let Some(list) = row.as_ref().and_then(stored_list)
                && !list.contains(&stored.device_pub)
            {
                refuse!("device was removed from its account");
            }
            stored.account_pub
        }
        (None, Some(intro)) => {
            if d.new_session_key != Some(intro.bundle.olm_identity) {
                refuse!("identity key does not match the bundle");
            }
            let cert = &intro.bundle.cert;
            match &row {
                Some(c) => {
                    // A new device of a known account: same account key, and on
                    // the newest device list we know of.
                    let pubkey = if c.is_self {
                        Some(me.cert.account_pub)
                    } else {
                        account_pub_of(c)
                    };
                    if pubkey != Some(cert.account_pub) {
                        refuse!("unknown device for this contact");
                    }
                    let newest = match stored_list(c) {
                        Some(l) if l.version >= intro.list.version => l,
                        _ => intro.list.clone(),
                    };
                    if !newest.contains(&cert.device_pub) {
                        refuse!("device is not on its account's device list");
                    }
                }
                None => {
                    if is_self {
                        refuse!("own account without a device list");
                    }
                    // An invite of ours, or (personas) a group invite or the
                    // group's roster (docs/GROUPS.md §7.1).
                    let invited = match intro.token {
                        Some(t) => {
                            s.redeem_invite_token(&t, &account, now)?
                                || (inner.persona && s.redeem_group_invite(&t, &account, now)?.is_some())
                        }
                        None => false,
                    };
                    if !invited {
                        match crate::group_ops::admits(s, inner, &cert.account_pub)? {
                            Some(name) => member_name = Some(name),
                            None if intro.token.is_some() => refuse!("invite unknown, already used or expired"),
                            None => refuse!("contact request without an invite"),
                        }
                    }
                    new_contact = true;
                }
            }
            devices_changed = true;
            cert.account_pub
        }
        (None, None) => refuse!("unknown sender"),
    };
    match &payload.content {
        Content::Text(_) if is_self => refuse!("plain text from an own device"),
        Content::File(_) if is_self => refuse!("file from an own device"),
        Content::SentText { .. } | Content::SentFile { .. } | Content::Contact(_) | Content::ContactRemoved(_)
            if !is_self =>
        {
            refuse!("sync message from another account")
        }
        Content::File(f) | Content::SentFile { file: f, .. } | Content::GroupFile { file: f, .. }
            if !files::valid_offer(f) =>
        {
            refuse!("invalid file description")
        }
        Content::File(f) | Content::SentFile { file: f, .. } | Content::GroupFile { file: f, .. }
            if s.file(&account, &f.file_id)?.is_some_and(|x| x.meta.is_some()) =>
        {
            refuse!("file id already used")
        }
        Content::FileChunk { file_id, index, data } if !files::valid_chunk(s, &account, file_id, *index, data)? => {
            refuse!("invalid file chunk")
        }
        Content::Contact(c) if c.account == me.account_id => refuse!("sync of our own account"),
        Content::DeviceList(l) if l.account_pub != account_pub || l.verify().is_err() => {
            refuse!("invalid device list")
        }
        Content::Link(_) => refuse!("unexpected link message"),
        Content::FastOffer(_) | Content::FastAnswer(_) if is_self => refuse!("fast path between own devices"),
        Content::FastOffer(o) if !crate::fast::valid_offer(o) => refuse!("invalid fast path offer"),
        Content::FastAnswer(a) if !crate::fast::valid_answer(a) => refuse!("invalid fast path answer"),
        Content::PersonaAdd { .. }
        | Content::PersonaLinkCode { .. }
        | Content::PersonaRemoved { .. }
        | Content::PersonaHello
            if !is_self || inner.persona =>
        {
            refuse!("persona sync outside the devices of a main account")
        }
        Content::PersonaAdd { label, .. } if !crate::persona::valid_label(label) => refuse!("invalid persona label"),
        Content::PersonaLinkCode { code, .. } if code.len() > crate::persona::MAX_LINK_CODE => {
            refuse!("persona link code too long")
        }
        _ => {}
    }
    if let Some(why) = crate::group_ops::refusal(s, inner, &payload.content, &account, &account_pub, is_self)? {
        refuse!("{why}");
    }
    if let Some(why) = crate::group_votes::refusal(s, inner, &payload.content, &account_pub)? {
        refuse!("{why}");
    }

    // 4. Persist: keys/routes, ratchet state, message — all in the caller's transaction.
    let mut events = Vec::new();
    // Blocked locally: messages and files are acknowledged (the sender cannot
    // tell) but dropped; everything else, group rosters and votes included,
    // is handled as usual.
    let blocked = !is_self && s.is_blocked(&account)?;
    let mut rotate = false;
    if new_contact {
        let wanted = member_name.unwrap_or_else(|| contact_name_from(&payload_device_name(payload)));
        let name = s.ensure_contact(&account, &wanted, now)?;
        events.push(Event::ContactAutoAdded { name });
    }
    let mut apply_list = |s: &mut Store, list: &DeviceList, events: &mut Vec<Event>| -> Result<()> {
        if let Some(gone) = apply_device_list(s, &account, &account_pub, list)? {
            devices_changed |= !gone.is_empty();
            if is_self && !list.contains(&me.cert.device_pub) {
                events.push(Event::Warning(
                    "this device was removed from your account by your primary device".into(),
                ));
            }
        }
        Ok(())
    };
    if let Some(intro) = &payload.intro {
        apply_list(s, &intro.list, &mut events)?;
        s.upsert_contact_device(&account, &contact_device(&intro.bundle, &intro.routes, None)?, now)?;
    }
    match &payload.content {
        Content::Routes(r) => {
            if let Some((_, mut dev)) = s.contact_device(&sender)? {
                dev.address = r.address.clone();
                dev.mailboxes = mailboxes_of(r);
                dev.routes_version = r.version;
                // Keep stored keys / token / bundle.
                (dev.olm_identity, dev.olm_fallback, dev.intro_token, dev.bundle) = (None, None, None, None);
                dev.send_intro = false;
                s.upsert_contact_device(&account, &dev, now)?;
            }
        }
        Content::DeviceList(l) => apply_list(s, l, &mut events)?,
        Content::Contact(c) => apply_contact_sync(s, inner, me, c, now, &mut events)?,
        Content::ContactRemoved(a) => {
            if let Some(c) = s.contact_by_account(a)?
                && !c.is_self
            {
                s.remove_contact(a)?;
                events.push(Event::ContactRemoved { name: c.name });
                rotate = true;
            }
        }
        // From a blocked account: acknowledged, never kept (below).
        Content::File(_) | Content::FileChunk { .. } | Content::GroupFile { .. } if blocked => {}
        Content::File(f) | Content::SentFile { file: f, .. } | Content::GroupFile { file: f, .. } => {
            s.set_file_meta(&account, &f.file_id, &files::meta_of(f), now)?;
        }
        Content::FileChunk { file_id, index, data } => s.put_file_chunk(&account, file_id, *index, data, now)?,
        // Worked on outside this transaction; a lost job only means no fast path.
        Content::FastOffer(offer) => inner.fast.job(crate::fast::Job::Offer {
            account,
            device: sender,
            offer: offer.clone(),
        }),
        Content::FastAnswer(answer) => inner.fast.job(crate::fast::Job::Answer {
            account,
            device: sender,
            answer: answer.clone(),
        }),
        Content::PersonaAdd {
            persona_id,
            account: persona_account,
            label,
        } => crate::persona::on_add(s, *persona_id, *persona_account, label, sender, now, &mut events)?,
        Content::PersonaLinkCode { persona_id, code } => {
            crate::persona::on_link_code(s, inner, *persona_id, code, &mut events)?
        }
        Content::PersonaRemoved { persona_id } => crate::persona::on_removed(s, *persona_id, &mut events)?,
        Content::PersonaHello => crate::persona::on_hello(s, inner, sender, now)?,
        Content::GroupText { .. } => {}
        c @ (Content::GroupProposal(_) | Content::GroupBallot(_)) => {
            let mut mine = Vec::new();
            match s.atomic(|s| crate::group_votes::apply(s, inner, c, &mut mine)) {
                Ok(()) => events.extend(mine),
                Err(e) => events.push(Event::Warning(format!("a vote could not be applied: {e}"))),
            }
        }
        c @ (Content::GroupRoster(_)
        | Content::GroupRosterRequest { .. }
        | Content::GroupJoin { .. }
        | Content::GroupWelcome { .. }
        | Content::GroupCards { .. }
        | Content::GroupHello { .. }
        | Content::GroupOffer { .. }
        | Content::GroupLeave(_)) => crate::group_ops::apply(s, inner, sender, &account, c, now, &mut events)?,
        Content::Text(_) | Content::SentText { .. } | Content::Link(_) => {}
    }
    s.save_olm_session(&sender, &d.session.session_id(), &d.session.to_pickle()?, now)?;
    if let Some(a) = &d.account {
        s.set_olm_account(&a.to_pickle()?)?;
    }
    let hlc = inner.hlc.lock().unwrap().observe(payload.hlc, now);
    let from = s.contact_by_account(&account)?.map(|c| c.name).unwrap_or_default();
    let (peer, outgoing, kind, body) = match &payload.content {
        // Kept only to recognize redeliveries; nothing is shown.
        Content::Text(_)
        | Content::File(_)
        | Content::FileChunk { .. }
        | Content::GroupText { .. }
        | Content::GroupFile { .. }
            if blocked =>
        {
            (account, false, MessageKind::Control, Vec::new())
        }
        Content::Text(t) => {
            events.push(Event::MessageReceived {
                from: from.clone(),
                message_id: payload.message_id,
                body: t.clone(),
                sent_at_ms: payload.sent_at_ms,
            });
            (account, false, MessageKind::Text, t.as_bytes().to_vec())
        }
        Content::SentText { peer, text } => {
            let to = s
                .contact_by_account(peer)?
                .map(|c| c.name)
                .unwrap_or_else(|| crate::short_hex(peer));
            events.push(Event::SentFromOtherDevice {
                to,
                message_id: payload.message_id,
                body: text.clone(),
                sent_at_ms: payload.sent_at_ms,
            });
            (*peer, true, MessageKind::Text, text.as_bytes().to_vec())
        }
        Content::File(f) => {
            events.push(Event::FileReceived {
                from: from.clone(),
                message_id: payload.message_id,
                name: f.name.clone(),
                size: f.size,
                sent_at_ms: payload.sent_at_ms,
            });
            (account, false, MessageKind::File, f.file_id.to_vec())
        }
        Content::SentFile { peer, file } => {
            let to = s
                .contact_by_account(peer)?
                .map(|c| c.name)
                .unwrap_or_else(|| crate::short_hex(peer));
            events.push(Event::FileSentFromOtherDevice {
                to,
                message_id: payload.message_id,
                name: file.name.clone(),
                size: file.size,
                sent_at_ms: payload.sent_at_ms,
            });
            (*peer, true, MessageKind::File, file.file_id.to_vec())
        }
        // Kept only to recognize redeliveries; the data is in the file.
        Content::FileChunk { .. } => (account, false, MessageKind::FileChunk, Vec::new()),
        Content::GroupFile {
            group_id,
            roster,
            seq,
            file,
        } => {
            let name = crate::group_ops::text(s, inner, sender, &account_pub, roster, *seq, &mut events)?;
            events.push(Event::GroupFileReceived {
                from: name,
                message_id: payload.message_id,
                name: file.name.clone(),
                size: file.size,
                sent_at_ms: payload.sent_at_ms,
            });
            (*group_id, false, MessageKind::File, file.file_id.to_vec())
        }
        Content::GroupText {
            group_id,
            roster,
            seq,
            text,
        } => {
            let name = crate::group_ops::text(s, inner, sender, &account_pub, roster, *seq, &mut events)?;
            events.push(Event::GroupMessage {
                from: name,
                message_id: payload.message_id,
                body: text.clone(),
                sent_at_ms: payload.sent_at_ms,
            });
            (*group_id, false, MessageKind::Text, text.as_bytes().to_vec())
        }
        c => (account, false, MessageKind::Control, postcard::to_stdvec(c)?),
    };
    let new_text = matches!(kind, MessageKind::Text | MessageKind::File);
    s.insert_incoming(
        &StoredMessage {
            message_id: payload.message_id,
            peer_account: peer,
            sender_account: account,
            sender_device: sender,
            counter: payload.counter,
            outgoing,
            body,
            sent_at_ms: payload.sent_at_ms,
            received_at_ms: None,
            // Copies of our own messages: delivery is tracked by the sending device.
            state: MessageState::Received,
            hlc,
            kind,
        },
        now,
    )?;
    // The last piece of a file (description or chunk) completes it.
    let file = match &payload.content {
        Content::File(f) | Content::SentFile { file: f, .. } | Content::GroupFile { file: f, .. } => Some(f.file_id),
        Content::FileChunk { file_id, .. } => Some(*file_id),
        _ => None,
    };
    if let Some(file_id) = file
        && let Some(status) = files::try_complete(s, &account, &file_id)?
        && let Some(m) = s.file_message(&account, &file_id)?
    {
        events.push(Event::FileComplete {
            message_id: m.message_id,
            ok: status == FileStatus::Complete,
        });
    }
    // A device we just met learns our routes, and its session gets confirmed.
    if known.is_none() {
        queue_routes(s, inner, &account, &[sender], now)?;
    }
    // Our other devices should know every device of our contacts.
    if devices_changed && !is_self {
        sync_contact(s, inner, &account, None, now)?;
    }
    Ok(Ok(Opened::Accepted {
        events,
        new_text,
        rotate,
    }))
}

fn payload_device_name(p: &Payload) -> String {
    p.intro
        .as_ref()
        .map(|i| i.bundle.cert.device_name.clone())
        .unwrap_or_default()
}

/// Merges a contact as known by one of our other devices.
fn apply_contact_sync(
    s: &mut Store,
    inner: &Inner,
    me: &Identity,
    cs: &ContactSync,
    now: u64,
    events: &mut Vec<Event>,
) -> Result<()> {
    let existing = s.contact_by_account(&cs.account)?;
    if existing.as_ref().is_some_and(|c| c.is_self) {
        return Ok(());
    }
    let pubkey = existing
        .as_ref()
        .and_then(account_pub_of)
        .or(cs.list.as_ref().map(|l| l.account_pub))
        .or(cs.devices.first().map(|d| d.bundle.cert.account_pub));
    let Some(pubkey) = pubkey else { return Ok(()) };
    if pubkey[..16] != cs.account {
        return Ok(()); // inconsistent sync: ignore
    }
    let name = s.ensure_contact(&cs.account, &cs.name, now)?;
    s.set_verified(&cs.account, cs.verified)?;
    if let Some(l) = &cs.list {
        apply_device_list(s, &cs.account, &pubkey, l)?;
    }
    let list = s.contact_by_account(&cs.account)?.and_then(|c| stored_list(&c));
    let mut new = Vec::new();
    for d in &cs.devices {
        let cert = &d.bundle.cert;
        if d.bundle.verify().is_err()
            || cert.account_pub != pubkey
            || list.as_ref().is_some_and(|l| !l.contains(&cert.device_pub))
        {
            continue;
        }
        let id = cert.device_id()?;
        if id == me.device_id {
            continue;
        }
        let was_known = s.contact_device(&id)?.is_some();
        if s.upsert_contact_device(&cs.account, &contact_device(&d.bundle, &d.routes, d.intro_token)?, now)?
            && !was_known
        {
            new.push(id);
        }
    }
    // Introduce this device to the contact's devices it did not know.
    queue_routes(s, inner, &cs.account, &new, now)?;
    if existing.is_none() {
        events.push(Event::ContactSynced { name });
    }
    Ok(())
}

/// This device (fresh, waiting after showing a link code) joins the account
/// of the primary device that sent `link`.
fn accept_link(
    s: &mut Store,
    inner: &Inner,
    me: &Identity,
    sender: DeviceId,
    link: Link,
    d: Decrypted,
    now: u64,
) -> Result<std::result::Result<Opened, String>> {
    macro_rules! refuse {
        ($($t:tt)*) => { return Ok(Err(format!($($t)*))) };
    }
    let Some(intro) = &d.payload.intro else {
        refuse!("link without introduction");
    };
    if d.new_session_key != Some(intro.bundle.olm_identity) {
        refuse!("identity key does not match the bundle");
    }
    match s.link_token()? {
        Some((t, expires)) if t == link.token && expires > now => {}
        _ => refuse!("no matching link request"),
    }
    if !s.contacts()?.is_empty() || !own_devices(s)?.is_empty() {
        refuse!("this device already has contacts");
    }
    let cert = &link.cert;
    if cert.verify().is_err() || cert.device_pub != me.cert.device_pub {
        refuse!("cert is not for this device");
    }
    if cert.account_pub != intro.bundle.cert.account_pub {
        refuse!("cert is not from the sender's account");
    }
    if link.list.account_pub != cert.account_pub
        || link.list.verify().is_err()
        || !link.list.contains(&cert.device_pub)
        || !link.list.contains(&intro.bundle.cert.device_pub)
    {
        refuse!("invalid device list");
    }
    let account = cert.account_id()?;
    if account != d.payload.sender_account {
        refuse!("sender account mismatch");
    }

    // Become a device of `account`: same device and Olm keys, new cert.
    let li = s.local_identity()?.ok_or(CoreError::NotInitialized)?;
    let device_key = DeviceKey::from_bytes(&li.device_secret)?;
    let bundle = DeviceBundle::issue(
        &device_key,
        cert.clone(),
        me.bundle.olm_identity,
        me.bundle.olm_fallback,
    );
    s.apply_link(&account, &cert.to_bytes()?, &bundle.to_bytes()?)?;
    s.ensure_self(&account, now)?;
    s.set_device_list(&account, link.list.version, &link.list.to_bytes()?)?;
    let mut primary = contact_device(&intro.bundle, &intro.routes, None)?;
    // Our inbound session is confirmed already, but the primary still needs our new bundle.
    primary.send_intro = true;
    s.upsert_contact_device(&account, &primary, now)?;
    let mut devices = vec![sender];
    for info in &link.devices {
        let c = &info.bundle.cert;
        if info.bundle.verify().is_err() || !link.list.contains(&c.device_pub) || c.account_pub != cert.account_pub {
            continue;
        }
        let id = c.device_id()?;
        if id != me.device_id && id != sender {
            s.upsert_contact_device(&account, &contact_device(&info.bundle, &info.routes, None)?, now)?;
            devices.push(id);
        }
    }
    s.save_olm_session(&sender, &d.session.session_id(), &d.session.to_pickle()?, now)?;
    if let Some(a) = &d.account {
        s.set_olm_account(&a.to_pickle()?)?;
    }
    let hlc = inner.hlc.lock().unwrap().observe(d.payload.hlc, now);
    s.insert_incoming(
        &StoredMessage {
            message_id: d.payload.message_id,
            peer_account: account,
            sender_account: account,
            sender_device: sender,
            counter: d.payload.counter,
            outgoing: false,
            body: Vec::new(),
            sent_at_ms: d.payload.sent_at_ms,
            received_at_ms: None,
            state: MessageState::Received,
            hlc,
            kind: MessageKind::Control,
        },
        now,
    )?;
    // Switch identity now: everything from here on (and every later message,
    // serialized by the database lock) speaks as the new account.
    inner.set_me(Arc::new(Identity {
        account_id: account,
        device_id: me.device_id,
        cert: cert.clone(),
        bundle,
        primary: false,
    }));
    queue_routes(s, inner, &account, &devices, now)?;
    if !inner.persona {
        // A new device of a main account asks for the personas to add.
        queue_control(s, inner, &account, &devices, &Content::PersonaHello, now)?;
    }
    Ok(Ok(Opened::Accepted {
        events: vec![Event::Linked {
            account: hex::encode(account),
        }],
        new_text: false,
        rotate: false,
    }))
}

#[cfg(test)]
mod tests;
