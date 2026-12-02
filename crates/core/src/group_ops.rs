//! Groups at work (docs/GROUPS.md §4, §7): creating one, inviting, joining,
//! sending to everyone, and what to do with what members send. Each group
//! lives in its own persona; the persona's contacts are the other members.
//! The rules for rosters are in [`crate::group`].
//!
//! Signing (rosters, invites, leaves) needs the persona's account key, which
//! only the device that created or joined with the persona holds: admin
//! actions and leaving happen there. Every device of the persona reads and
//! writes the group.

use crate::group::{
    self, Change, GroupError, GroupInvite, Leave, Member, Role, Roster, RosterBody, Suspension, Transport,
    check_genesis, check_next, check_welcome, now_min,
};
use crate::payload::{Card, Content};
use crate::{Core, CoreError, Event, Inner, Invite, MAX_TEXT_BYTES, Result, e2ee, invite, now_ms};
use rand_core::RngCore;
use sealtor_crypto::{AccountKey, account_id_of};
use sealtor_proto::{AccountId, DeviceId};
use sealtor_storage::{GroupRequest, GroupRow, MessageKind, Store, StoredMessage};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

fn transport_code(t: Transport) -> u8 {
    match t {
        Transport::Relay => 0,
        Transport::Mixed => 1,
        Transport::Tor => 2,
    }
}

fn transport_of(code: u8) -> Transport {
    match code {
        1 => Transport::Mixed,
        2 => Transport::Tor,
        _ => Transport::Relay,
    }
}

/// Whether a persona with this group runs an onion service: the transport
/// allows direct connections and (except for Tor-only groups, which need it)
/// the member has not switched it off.
pub(crate) fn wants_onion(g: Option<&GroupRow>) -> bool {
    g.is_some_and(|g| {
        g.state != LEFT
            && match transport_of(g.transport) {
                Transport::Relay => false,
                Transport::Mixed => g.direct,
                Transport::Tor => true,
            }
    })
}

/// The group clock in minutes (shifted in tests, see [`Core::test_advance_group_clock`]).
pub(crate) fn clock(inner: &Inner) -> u64 {
    now_min() + inner.group_clock_skew.load(std::sync::atomic::Ordering::Relaxed)
}

/// Checks `next` after `prev`, with the base roster and known vetoes a
/// vote or a freeze needs.
fn verify_next(s: &Store, inner: &Inner, prev: &Roster, next: &Roster) -> Result<Vec<Change>> {
    let gid = prev.body.group_id;
    let (base, vetoes) = match &next.proof {
        group::Proof::Vote(c) | group::Proof::Freeze(c) => {
            let base = s
                .roster_version(&gid, c.proposal.base_version)?
                .map(|b| decode(&b))
                .transpose()?;
            (base, crate::group_votes::ballots_for(s, &c.proposal.hash())?)
        }
        group::Proof::Admin { .. } => (None, Vec::new()),
    };
    Ok(check_next(prev, next, clock(inner), base.as_ref(), &vetoes)?)
}

/// Edits one member of the next roster: (member, roster time, our key).
type MemberEdit = Box<dyn FnOnce(&mut Member, u64, [u8; 32])>;

const JOINING: u8 = 0;
const MEMBER: u8 = 1;
const LEFT: u8 = 2;
/// Members' devices per `Welcome` message, so each fits an envelope.
const CARDS_PER_WELCOME: usize = 8;
/// Roster versions sent for one `GroupRosterRequest`.
const ROSTERS_PER_REQUEST: u32 = 20;

/// The group of a persona, as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInfo {
    pub name: String,
    pub state: GroupState,
    /// How copies travel (docs/GROUPS.md §8.1).
    pub transport: Transport,
    /// The group's settings (changed only by a vote).
    pub policy: group::Policy,
    /// Our name in the group (the one asked for, while joining).
    pub me: String,
    pub version: u64,
    /// In rank order (earliest first).
    pub members: Vec<MemberInfo>,
    /// Join requests waiting for an admin (manual invites).
    pub requests: Vec<String>,
    /// Our own onion service is on (only matters with direct connections).
    pub direct: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupState {
    /// Waiting for an admin to let us in.
    Joining,
    Member,
    Left,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInfo {
    pub name: String,
    /// A short picture of the member's key (look-alike names differ here).
    pub fingerprint: String,
    pub admin: bool,
    pub me: bool,
    pub muted_until_ms: Option<u64>,
    pub suspended: bool,
    /// Sent its signed leave; not yet dropped from the roster.
    pub leaving: bool,
}

/// What an admin can do alone (docs/GROUPS.md §5.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupAction {
    Mute { name: String, minutes: u64 },
    Unmute { name: String },
    Suspend { name: String },
    Reinstate { name: String },
    Approve { name: String },
    Reject { name: String },
    Rename { name: String },
}

fn decode(bytes: &[u8]) -> Result<Roster> {
    Ok(postcard::from_bytes(bytes)?)
}

pub(crate) fn decode_roster(bytes: &[u8]) -> Result<Roster> {
    decode(bytes)
}

pub(crate) fn latest_roster(s: &Store, gid: &[u8; 16]) -> Result<Option<Roster>> {
    latest(s, gid)
}

pub(crate) fn sign_key(s: &Store) -> Result<AccountKey> {
    account_key(s)
}

pub(crate) fn joined_group(s: &Store) -> Result<(GroupRow, Roster)> {
    joined(s)
}

/// Every member's devices (suspended ones too) and our other devices.
pub(crate) fn devices_to_all(s: &Store, r: &Roster, me: &[u8; 32]) -> Result<Vec<DeviceId>> {
    devices_of(s, r, me, |_| true)
}

/// Stores and sends a roster nobody signs (a vote's result or a freeze).
pub(crate) fn publish_any(s: &mut Store, inner: &Inner, prev: &Roster, next: &Roster) -> Result<Vec<Change>> {
    let changes = s.atomic(|s| publish(s, inner, prev, next, None, crate::now_ms()))?;
    crate::group_votes::settled(s, next)?;
    Ok(changes)
}

fn encode(r: &Roster) -> Result<Vec<u8>> {
    Ok(postcard::to_stdvec(r)?)
}

fn latest(s: &Store, gid: &[u8; 16]) -> Result<Option<Roster>> {
    s.latest_roster(gid)?.map(|b| decode(&b)).transpose()
}

pub(crate) fn my_key(inner: &Inner) -> [u8; 32] {
    inner.me().cert.account_pub
}

/// The persona's account key: only on the device it was created or joined on.
fn account_key(s: &Store) -> Result<AccountKey> {
    let li = s.local_identity()?.ok_or(CoreError::NotInitialized)?;
    if li.account_secret.is_empty() {
        return Err(CoreError::GroupNotPrimary);
    }
    Ok(AccountKey::from_bytes(&li.account_secret)?)
}

fn id_of(account: &[u8; 32]) -> Result<AccountId> {
    Ok(account_id_of(account)?)
}

/// Members that sent their signed leave.
fn leaving(s: &Store, gid: &[u8; 16]) -> Result<Vec<Leave>> {
    s.group_leaves(gid)?
        .iter()
        .map(|b| Ok(postcard::from_bytes(b)?))
        .collect()
}

/// The group we are a member of (refuses while joining or after leaving).
fn joined(s: &Store) -> Result<(GroupRow, Roster)> {
    let g = s.group()?.ok_or(CoreError::NoGroup)?;
    match g.state {
        JOINING => return Err(CoreError::GroupJoining),
        LEFT => return Err(CoreError::GroupLeft),
        _ => {}
    }
    let r = latest(s, &g.group_id)?.ok_or(CoreError::NoGroup)?;
    Ok((g, r))
}

/// Devices of the members `pick` selects (never ours), followed by our own
/// other devices.
fn devices_of(s: &Store, roster: &Roster, me: &[u8; 32], pick: impl Fn(&Member) -> bool) -> Result<Vec<DeviceId>> {
    let mut out = Vec::new();
    for m in roster.body.members.iter().filter(|m| m.account != *me && pick(m)) {
        if let Some(c) = s.contact_by_account(&id_of(&m.account)?)? {
            out.extend(c.devices.iter().map(|d| d.device_id));
        }
    }
    out.extend(e2ee::own_devices(s)?);
    Ok(out)
}

/// Members who still get group messages: not suspended, not leaving.
fn receiving(m: &Member, gone: &HashSet<[u8; 32]>) -> bool {
    m.suspended.is_none() && !gone.contains(&m.account)
}

fn queue(s: &mut Store, inner: &Inner, gid: &[u8; 16], targets: &[DeviceId], c: &Content, now: u64) -> Result<()> {
    e2ee::queue_control(s, inner, gid, targets, c, now)
}

/// A member's devices as we know them, for other members.
fn card_of(s: &Store, account: &AccountId) -> Result<Option<Card>> {
    let Some(c) = s.contact_by_account(account)? else {
        return Ok(None);
    };
    let Some(list) = e2ee::stored_list(&c) else {
        return Ok(None);
    };
    Ok(Some(Card {
        list,
        devices: c.devices.iter().filter_map(e2ee::device_info).collect(),
    }))
}

/// Stores `next` (already checked), sends it to every member of either
/// version, and applies what it changed here. `keep`: see [`applied`].
fn publish(
    s: &mut Store,
    inner: &Inner,
    prev: &Roster,
    next: &Roster,
    keep: Option<AccountId>,
    now: u64,
) -> Result<Vec<Change>> {
    let changes = verify_next(s, inner, prev, next)?;
    let gid = next.body.group_id;
    s.put_roster(&gid, next.body.version, &encode(next)?)?;
    let me = my_key(inner);
    let mut targets = devices_of(s, prev, &me, |_| true)?;
    for d in devices_of(s, next, &me, |m| prev.member(&m.account).is_none())? {
        if !targets.contains(&d) {
            targets.push(d);
        }
    }
    queue(s, inner, &gid, &targets, &Content::GroupRoster(next.clone()), now)?;
    applied(s, next, keep)?;
    Ok(changes)
}

/// Housekeeping after accepting `next`: contacts that are no longer members
/// (and are not waiting to be let in) are forgotten, with their leaves.
/// `keep` is the sender of the message being received, if any: its device
/// must stay until that message is stored; the next change sweeps it.
fn applied(s: &mut Store, next: &Roster, keep: Option<AccountId>) -> Result<()> {
    let gid = next.body.group_id;
    let waiting: HashSet<AccountId> = s.group_requests(&gid)?.into_iter().map(|q| q.account_id).collect();
    for c in s.contacts()? {
        if c.is_self || Some(c.account_id) == keep || waiting.contains(&c.account_id) {
            continue;
        }
        if next.member_by_id(&c.account_id).is_none() {
            s.remove_contact(&c.account_id)?;
        }
    }
    for leave in leaving(s, &gid)? {
        if next.member(&leave.account).is_none() {
            s.remove_group_leave(&gid, &leave.account)?;
        }
    }
    Ok(())
}

/// The next version's body, with what is due anyway: members who left (with
/// their leaves as evidence) and suspensions older than a week dropped.
fn next_body(s: &Store, inner: &Inner, prev: &Roster) -> Result<RosterBody> {
    let mut b = prev.next_body(clock(inner));
    for leave in leaving(s, &prev.body.group_id)? {
        if let Some(pos) = b.members.iter().position(|m| m.account == leave.account) {
            b.members.remove(pos);
            b.departures.push(leave);
        }
    }
    let at = b.at;
    b.members
        .retain(|m| !m.suspended.as_ref().is_some_and(|x| x.at + group::SUSPENSION_MIN <= at));
    Ok(b)
}

/// Signs and publishes a change of ours (we must be an admin here).
fn change(
    s: &mut Store,
    inner: &Inner,
    keep: Option<AccountId>,
    now: u64,
    edit: impl FnOnce(&mut RosterBody, &Roster) -> Result<()>,
) -> Result<Vec<Change>> {
    let (_, prev) = joined(s)?;
    let key = account_key(s)?;
    match prev.member(&key.public()) {
        Some((_, m)) if m.role == Role::Admin => {}
        _ => return Err(CoreError::NotGroupAdmin),
    }
    let mut body = next_body(s, inner, &prev)?;
    edit(&mut body, &prev)?;
    if body.members.is_empty() {
        return Err(CoreError::Internal("a group needs at least one member".into()));
    }
    let next = Roster::sign(body, &key);
    s.atomic(|s| publish(s, inner, &prev, &next, keep, now))
}

/// Lets `account` in: adds it to the roster, tells the members its devices,
/// and sends it the roster and their devices.
fn admit(s: &mut Store, inner: &Inner, account: &AccountId, name: &str, now: u64) -> Result<Vec<Change>> {
    let c = s
        .contact_by_account(account)?
        .ok_or_else(|| CoreError::UnknownContact(crate::short_hex(account)))?;
    let account_pub = e2ee::account_pub_of(&c).ok_or(CoreError::NoKeys)?;
    let (g, prev) = joined(s)?;
    let gid = g.group_id;
    let changes = if prev.member(&account_pub).is_some() {
        Vec::new()
    } else {
        let wanted = name.to_owned();
        change(s, inner, Some(*account), now, move |b, _| {
            let name = group::free_name(b, &wanted);
            b.members.push(Member {
                account: account_pub,
                name,
                role: Role::Member,
                since: b.at,
                muted_until: None,
                suspended: None,
            });
            Ok(())
        })?
    };
    s.remove_group_request(&gid, account)?;
    let roster = latest(s, &gid)?.ok_or(CoreError::NoGroup)?;
    if let Some((_, m)) = roster.member(&account_pub) {
        s.rename_contact(account, &m.name)?;
    }
    let me = my_key(inner);
    let gone: HashSet<_> = leaving(s, &gid)?.into_iter().map(|l| l.account).collect();
    // The members learn the newcomer's devices…
    if let Some(card) = card_of(s, account)? {
        let others = devices_of(s, &roster, &me, |m| m.account != account_pub && receiving(m, &gone))?;
        let cards = Content::GroupCards {
            group_id: gid,
            cards: vec![card],
        };
        queue(s, inner, &gid, &others, &cards, now)?;
    }
    // …and the newcomer the roster and the members' devices.
    let mut cards = Vec::new();
    for m in &roster.body.members {
        if m.account != me
            && m.account != account_pub
            && receiving(m, &gone)
            && let Some(card) = card_of(s, &id_of(&m.account)?)?
        {
            cards.push(card);
        }
    }
    let newcomer: Vec<DeviceId> = c.devices.iter().map(|d| d.device_id).collect();
    let mut parts: Vec<Vec<Card>> = cards.chunks(CARDS_PER_WELCOME).map(<[Card]>::to_vec).collect();
    if parts.is_empty() {
        parts.push(Vec::new());
    }
    for cards in parts {
        let welcome = Content::GroupWelcome {
            roster: roster.clone(),
            cards,
        };
        queue(s, inner, &gid, &newcomer, &welcome, now)?;
    }
    Ok(changes)
}

/// Becomes a contact of the member a card describes and says hello.
fn add_member(s: &mut Store, inner: &Inner, roster: &Roster, card: &Card, now: u64) -> Result<()> {
    if card.list.verify().is_err() {
        return Ok(());
    }
    let account_pub = card.list.account_pub;
    if account_pub == my_key(inner) {
        return Ok(());
    }
    let Some((_, member)) = roster.member(&account_pub) else {
        return Ok(());
    };
    let account = id_of(&account_pub)?;
    if s.contact_by_account(&account)?.is_some() {
        return Ok(());
    }
    s.ensure_contact(&account, &member.name, now)?;
    e2ee::apply_device_list(s, &account, &account_pub, &card.list)?;
    let mut devices = Vec::new();
    for d in &card.devices {
        let cert = &d.bundle.cert;
        if d.bundle.verify().is_err() || cert.account_pub != account_pub || !card.list.contains(&cert.device_pub) {
            continue;
        }
        let dev = invite::contact_device(&d.bundle, &d.routes, None)?;
        if s.upsert_contact_device(&account, &dev, now)? {
            devices.push(dev.device_id);
        }
    }
    let hello = Content::GroupHello {
        group_id: roster.body.group_id,
    };
    e2ee::queue_control(s, inner, &account, &devices, &hello, now)?;
    e2ee::sync_contact(s, inner, &account, None, now)
}

// ------------------------------------------------------------ receiving
// Called by e2ee::accept: `refusal` before any write, `apply` and `text`
// inside the receiving transaction.

/// Whether an unknown account may become a contact because it is in our
/// group's roster; its name there if so.
pub(crate) fn admits(s: &Store, inner: &Inner, account_pub: &[u8; 32]) -> Result<Option<String>> {
    if !inner.persona {
        return Ok(None);
    }
    let Some(g) = s.group()? else { return Ok(None) };
    if g.state == LEFT {
        return Ok(None);
    }
    let Some(r) = latest(s, &g.group_id)? else {
        return Ok(None);
    };
    Ok(r.member(account_pub)
        .filter(|(_, m)| m.suspended.is_none())
        .map(|(_, m)| m.name.clone()))
}

/// Why a group message must be refused, if it must.
pub(crate) fn refusal(
    s: &Store,
    inner: &Inner,
    content: &Content,
    account: &AccountId,
    account_pub: &[u8; 32],
    is_self: bool,
) -> Result<Option<&'static str>> {
    use Content as C;
    let group_content = matches!(
        content,
        C::GroupRoster(_)
            | C::GroupRosterRequest { .. }
            | C::GroupJoin { .. }
            | C::GroupWelcome { .. }
            | C::GroupCards { .. }
            | C::GroupHello { .. }
            | C::GroupText { .. }
            | C::GroupFile { .. }
            | C::GroupOffer { .. }
            | C::GroupLeave(_)
    );
    if !group_content {
        return Ok(None);
    }
    if !inner.persona {
        return Ok(Some("group message for an account that is not a persona"));
    }
    let Some(g) = s.group()? else {
        // Our other device made or joined the group: its roster tells us.
        return Ok(match content {
            C::GroupRoster(_) if is_self => None,
            _ => Some("no group here"),
        });
    };
    let gid = g.group_id;
    let wrong = |id: &[u8; 16]| *id != gid;
    if is_self && !matches!(content, C::GroupRoster(_) | C::GroupLeave(_)) {
        return Ok(Some("group message from an own device"));
    }
    let roster = latest(s, &gid)?;
    let member = roster
        .as_ref()
        .and_then(|r| r.member(account_pub).map(|(_, m)| m.clone()));
    Ok(match content {
        C::GroupRoster(r) if wrong(&r.body.group_id) => Some("roster of another group"),
        C::GroupRosterRequest { group_id, .. } if wrong(group_id) || member.is_none() => {
            Some("roster request from outside the group")
        }
        C::GroupJoin { group_id, name } => {
            let admin = roster
                .as_ref()
                .and_then(|r| r.member(&my_key(inner)))
                .is_some_and(|(_, m)| m.role == Role::Admin);
            if wrong(group_id) || g.state != MEMBER || !admin {
                Some("join request not for us")
            } else if s.group_invitee(&gid, account)?.is_none() {
                Some("join request without a group invite")
            } else if !group::valid_name(name, group::MAX_NAME_CHARS) {
                Some("invalid name")
            } else {
                None
            }
        }
        C::GroupWelcome { roster: r, .. } => {
            let from_inviter = g.state == JOINING && g.inviter == Some(*account);
            let from_admin = g.state == MEMBER && member.as_ref().is_some_and(|m| m.role == Role::Admin);
            if wrong(&r.body.group_id) || !(from_inviter || from_admin) {
                Some("welcome not for us")
            } else {
                None
            }
        }
        C::GroupCards { group_id, .. } | C::GroupHello { group_id } if wrong(group_id) || member.is_none() => {
            Some("not a member of our group")
        }
        C::GroupText { group_id, .. } | C::GroupFile { group_id, .. } => {
            let gone = leaving(s, &gid)?.iter().any(|l| l.account == *account_pub);
            let too_big = match content {
                C::GroupText { text, .. } => text.len() > MAX_TEXT_BYTES,
                C::GroupFile { file, .. } => {
                    let max = roster.as_ref().map_or(0, |r| r.body.policy.file_max_mib as u64) * 1024 * 1024;
                    file.size > max
                }
                _ => false,
            };
            if wrong(group_id) || g.state != MEMBER {
                Some("not our group")
            } else if too_big {
                Some("message or file too large for this group")
            } else {
                match &member {
                    None => Some("not a member of our group"),
                    Some(m) if m.suspended.is_some() || gone => Some("member suspended or leaving"),
                    Some(m) if m.muted(clock(inner)) => Some("member muted"),
                    Some(_) => None,
                }
            }
        }
        C::GroupOffer { group_id, name, code } => {
            if wrong(group_id) || member.is_none() || g.state != MEMBER {
                Some("offer from outside the group")
            } else if !group::valid_name(name, group::MAX_GROUP_NAME_CHARS) || code.len() > 8 * 1024 {
                Some("invalid offer")
            } else if GroupInvite::decode(code, crate::now_ms()).is_err() {
                Some("offer with an invalid invite")
            } else {
                None
            }
        }
        C::GroupLeave(l) => {
            if wrong(&l.group_id) || l.account != *account_pub || !l.verify() || member.is_none() {
                Some("invalid leave")
            } else {
                None
            }
        }
        _ => None,
    })
}

/// Applies an accepted group message (not `GroupText`, see [`text`]). A
/// failure is undone and reported, never passed on: it must not keep the
/// mailbox from being emptied.
pub(crate) fn apply(
    s: &mut Store,
    inner: &Inner,
    sender: DeviceId,
    account: &AccountId,
    content: &Content,
    now: u64,
    events: &mut Vec<Event>,
) -> Result<()> {
    let mut mine = Vec::new();
    match s.atomic(|s| apply_now(s, inner, sender, account, content, now, &mut mine)) {
        Ok(()) => events.extend(mine),
        Err(e) => events.push(Event::Warning(format!("a group message could not be applied: {e}"))),
    }
    Ok(())
}

fn apply_now(
    s: &mut Store,
    inner: &Inner,
    sender: DeviceId,
    account: &AccountId,
    content: &Content,
    now: u64,
    events: &mut Vec<Event>,
) -> Result<()> {
    let Some(g) = s.group()? else {
        // From our own device (checked): the group it made or joined.
        if let Content::GroupRoster(r) = content
            && check_welcome(r, &my_key(inner), clock(inner)).is_ok()
        {
            let row = GroupRow {
                group_id: r.body.group_id,
                state: MEMBER,
                my_name: r
                    .member(&my_key(inner))
                    .map(|(_, m)| m.name.clone())
                    .unwrap_or_default(),
                inviter: None,
                transport: transport_code(r.body.policy.transport),
                direct: true,
            };
            s.add_group(&row, now)?;
            s.put_roster(&row.group_id, r.body.version, &encode(r)?)?;
            events.push(Event::GroupJoined {
                group: r.body.name.clone(),
            });
        }
        return Ok(());
    };
    let gid = g.group_id;
    match content {
        Content::GroupRoster(r) => on_roster(s, inner, &g, sender, *account, r, events)?,
        Content::GroupRosterRequest { from_version, .. } => {
            for b in s.rosters_after(&gid, *from_version, ROSTERS_PER_REQUEST)? {
                queue(s, inner, &gid, &[sender], &Content::GroupRoster(decode(&b)?), now)?;
            }
        }
        Content::GroupJoin { name, .. } => {
            let manual = s.group_invitee(&gid, account)?.unwrap_or(true);
            if manual {
                let req = GroupRequest {
                    account_id: *account,
                    name: name.clone(),
                    manual: true,
                };
                s.put_group_request(&gid, &req, now)?;
                events.push(Event::GroupJoinRequest { name: name.clone() });
            } else {
                match admit(s, inner, account, name, now) {
                    Ok(changes) if !changes.is_empty() => events.push(Event::GroupUpdated { changes }),
                    Ok(_) => {}
                    // E.g. this device cannot sign: another of ours will.
                    Err(e) => events.push(Event::Warning(format!("cannot let {name} in: {e}"))),
                }
            }
        }
        Content::GroupWelcome { roster, cards } => {
            if g.state == JOINING {
                if let Err(e) = check_welcome(roster, &my_key(inner), clock(inner)) {
                    events.push(Event::Warning(format!("refused the group's welcome: {e}")));
                    return Ok(());
                }
                s.put_roster(&gid, roster.body.version, &encode(roster)?)?;
                s.set_group_state(&gid, MEMBER)?;
                let own = e2ee::own_devices(s)?;
                queue(s, inner, &gid, &own, &Content::GroupRoster(roster.clone()), now)?;
                if let Some((_, m)) = roster.member_by_id(account) {
                    s.rename_contact(account, &m.name)?;
                }
                events.push(Event::GroupJoined {
                    group: roster.body.name.clone(),
                });
            }
            let current = latest(s, &gid)?.unwrap_or_else(|| roster.clone());
            for card in cards {
                add_member(s, inner, &current, card, now)?;
            }
        }
        Content::GroupOffer { name, code, .. } => {
            let from = latest(s, &gid)?
                .and_then(|r| r.member_by_id(account).map(|(_, m)| m.name.clone()))
                .unwrap_or_default();
            events.push(Event::GroupOffer {
                from,
                group: name.clone(),
                code: code.clone(),
            });
        }
        Content::GroupCards { cards, .. } => {
            if let Some(r) = latest(s, &gid)? {
                for card in cards {
                    add_member(s, inner, &r, card, now)?;
                }
            }
        }
        Content::GroupLeave(leave) => {
            s.put_group_leave(&gid, &leave.account, &postcard::to_stdvec(leave)?)?;
            if leave.account == my_key(inner) {
                s.set_group_state(&gid, LEFT)?;
            } else if let Some(r) = latest(s, &gid)?
                && let Some((_, m)) = r.member(&leave.account)
            {
                events.push(Event::GroupUpdated {
                    changes: vec![Change::Left { name: m.name.clone() }],
                });
                // An admin here drops it from the roster right away.
                let admin = r.member(&my_key(inner)).is_some_and(|(_, m)| m.role == Role::Admin);
                if admin
                    && account_key(s).is_ok()
                    && let Err(e) = change(s, inner, Some(*account), now, |_, _| Ok(()))
                {
                    events.push(Event::Warning(format!("cannot drop {} from the roster: {e}", m.name)));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn on_roster(
    s: &mut Store,
    inner: &Inner,
    g: &GroupRow,
    sender: DeviceId,
    sender_account: AccountId,
    r: &Roster,
    events: &mut Vec<Event>,
) -> Result<()> {
    let gid = g.group_id;
    if g.state == JOINING {
        return Ok(()); // the Welcome brings the first one
    }
    let Some(prev) = latest(s, &gid)? else {
        return Ok(());
    };
    let (pv, v) = (prev.body.version, r.body.version);
    if v == pv && r.hash() != prev.hash() {
        // Two admins at once: the lower hash wins (docs/GROUPS.md §5.2).
        if r.hash() < prev.hash()
            && let Some(before) = s.roster_version(&gid, v - 1)?
        {
            let before = decode(&before)?;
            if verify_next(s, inner, &before, r).is_ok() {
                s.put_roster(&gid, v, &encode(r)?)?;
                applied(s, r, Some(sender_account))?;
                events.push(Event::Warning(
                    "two admins changed the group at the same time; the other change won".into(),
                ));
            }
        }
        return Ok(());
    }
    if v <= pv {
        return Ok(());
    }
    if v > pv + 1 {
        let req = Content::GroupRosterRequest {
            group_id: gid,
            from_version: pv,
        };
        return queue(s, inner, &gid, &[sender], &req, now_ms());
    }
    match verify_next(s, inner, &prev, r) {
        Ok(changes) => {
            s.put_roster(&gid, v, &encode(r)?)?;
            crate::group_votes::settled(s, r)?;
            let known: HashSet<_> = leaving(s, &gid)?.into_iter().map(|l| l.account).collect();
            applied(s, r, Some(sender_account))?;
            // A leave was already shown when it arrived.
            let changes: Vec<_> = changes
                .into_iter()
                .filter(|c| match c {
                    Change::Left { name } => !prev
                        .member_by_name(name)
                        .is_some_and(|(_, m)| known.contains(&m.account)),
                    _ => true,
                })
                .collect();
            if !changes.is_empty() {
                events.push(Event::GroupUpdated { changes });
            }
        }
        Err(e) => {
            // A vote we know was vetoed: the others should know it too.
            if matches!(e, CoreError::Group(GroupError::NotAllowed)) {
                crate::group_votes::spread_vetoes(s, inner, r)?;
            }
            events.push(Event::Warning(format!("refused a group roster: {e}")))
        }
    }
    Ok(())
}

/// Group message numbers skipped by one device, kept to be reported at most.
const MAX_MISSING: u64 = 100;
/// A missing number is reported once it stayed missing this long (copies
/// may arrive out of order: directly and through a relay).
const MISSING_AFTER_MS: u64 = 60 * 60 * 1000;

/// Reports the group messages that stayed missing (docs/GROUPS.md §8.3).
pub(crate) fn report_gaps(s: &mut Store, events: &mut Vec<Event>) -> Result<()> {
    let Some(g) = s.group()? else { return Ok(()) };
    let now = crate::now_ms();
    let gaps = s.take_group_missing(&g.group_id, now.saturating_sub(MISSING_AFTER_MS))?;
    if gaps.is_empty() {
        return Ok(());
    }
    let r = latest(s, &g.group_id)?;
    for (device, missing) in gaps {
        let from = s
            .contact_device(&device)?
            .and_then(|(account, _)| r.as_ref()?.member_by_id(&account).map(|(_, m)| m.name.clone()))
            .unwrap_or_else(|| crate::short_hex(&device));
        events.push(Event::GroupGap { from, missing });
    }
    Ok(())
}

/// An accepted `GroupText` or `GroupFile`: the sender's name for the event.
/// Also notes its number (gaps), asks the sender for a roster we missed, and
/// warns if the group split.
pub(crate) fn text(
    s: &mut Store,
    inner: &Inner,
    sender: DeviceId,
    account_pub: &[u8; 32],
    roster_ref: &group::RosterRef,
    seq: u64,
    events: &mut Vec<Event>,
) -> Result<String> {
    let Some(g) = s.group()? else {
        return Ok(String::new());
    };
    let gid = g.group_id;
    if seq > 0 {
        s.observe_group_seq(&gid, &sender, seq, crate::now_ms(), MAX_MISSING)?;
    }
    let Some(r) = latest(s, &gid)? else {
        return Ok(String::new());
    };
    let ours = r.reference();
    if roster_ref.version > ours.version || (roster_ref.version == ours.version && roster_ref.hash != ours.hash) {
        if roster_ref.version == ours.version {
            events.push(Event::Warning(
                "this group's members do not all have the same roster; asking for theirs".into(),
            ));
        }
        let req = Content::GroupRosterRequest {
            group_id: gid,
            from_version: ours.version.min(roster_ref.version.saturating_sub(1)),
        };
        queue(s, inner, &gid, &[sender], &req, now_ms())?;
    }
    Ok(r.member(account_pub).map(|(_, m)| m.name.clone()).unwrap_or_default())
}

/// The content to send for a group message to `device` of `device_account`.
pub(crate) fn outgoing_text(
    s: &Store,
    inner: &Inner,
    m: &StoredMessage,
    device_account: &AccountId,
) -> Result<Option<Content>> {
    if !inner.persona || *device_account == inner.me().account_id {
        return Ok(None);
    }
    let Some(g) = s.group()? else { return Ok(None) };
    if g.group_id != m.peer_account {
        return Ok(None);
    }
    let r = latest(s, &g.group_id)?.ok_or(CoreError::NoGroup)?;
    Ok(Some(Content::GroupText {
        group_id: g.group_id,
        roster: r.reference(),
        seq: s.group_sent_seq(&m.message_id)?.unwrap_or(0),
        text: String::from_utf8_lossy(&m.body).into_owned(),
    }))
}

/// The content to send for a group file to `device_account`.
pub(crate) fn outgoing_file(
    s: &Store,
    inner: &Inner,
    m: &StoredMessage,
    device_account: &AccountId,
) -> Result<Option<Content>> {
    if !inner.persona || *device_account == inner.me().account_id {
        return Ok(None);
    }
    let Some(g) = s.group()? else { return Ok(None) };
    if g.group_id != m.peer_account {
        return Ok(None);
    }
    let r = latest(s, &g.group_id)?.ok_or(CoreError::NoGroup)?;
    let file_id: [u8; 16] = m.body[..]
        .try_into()
        .map_err(|_| CoreError::Internal("bad file message".into()))?;
    let meta = s
        .file(&m.sender_account, &file_id)?
        .and_then(|f| f.meta)
        .ok_or_else(|| CoreError::Internal("file to send vanished".into()))?;
    Ok(Some(Content::GroupFile {
        group_id: g.group_id,
        roster: r.reference(),
        seq: s.group_sent_seq(&m.message_id)?.unwrap_or(0),
        file: crate::payload::FileOffer {
            file_id,
            name: meta.name,
            size: meta.size,
            sha256: meta.sha256,
            chunks: meta.chunks,
        },
    }))
}

// ------------------------------------------------------------ the API

impl Core {
    fn persona_only(&self) -> Result<()> {
        if !self.inner.persona {
            return Err(CoreError::GroupNeedsPersona);
        }
        Ok(())
    }

    /// Starts a group in this persona, with us as its only member and admin.
    pub async fn create_group(&self, name: &str, my_name: &str, transport: Transport) -> Result<GroupInfo> {
        self.persona_only()?;
        let (name, my_name) = (name.trim().to_owned(), my_name.trim().to_owned());
        if !group::valid_name(&name, group::MAX_GROUP_NAME_CHARS) || !group::valid_name(&my_name, group::MAX_NAME_CHARS)
        {
            return Err(CoreError::BadGroupName);
        }
        let inner = self.inner.clone();
        let info = self
            .inner
            .db_core(move |s| {
                if s.group()?.is_some() {
                    return Err(CoreError::GroupExists);
                }
                let key = account_key(s)?;
                let mut gid = [0u8; 16];
                rand_core::OsRng.fill_bytes(&mut gid);
                let at = clock(&inner);
                let roster = Roster::sign(
                    RosterBody {
                        group_id: gid,
                        version: 1,
                        at,
                        name,
                        members: vec![Member {
                            account: key.public(),
                            name: my_name.clone(),
                            role: Role::Admin,
                            since: at,
                            muted_until: None,
                            suspended: None,
                        }],
                        policy: group::Policy {
                            transport,
                            ..Default::default()
                        },
                        departures: Vec::new(),
                        frozen: Vec::new(),
                    },
                    &key,
                );
                check_genesis(&roster)?;
                s.atomic(|s| {
                    s.add_group(
                        &GroupRow {
                            group_id: gid,
                            state: MEMBER,
                            my_name,
                            inviter: None,
                            transport: transport_code(transport),
                            direct: true,
                        },
                        now_ms(),
                    )?;
                    s.put_roster(&gid, 1, &encode(&roster)?)?;
                    // Our other devices learn the group too.
                    let own = e2ee::own_devices(s)?;
                    queue(s, &inner, &gid, &own, &Content::GroupRoster(roster.clone()), now_ms())
                })?;
                info(s, &inner)
            })
            .await?;
        self.inner.apply_group_transport().await?;
        Ok(info)
    }

    /// This persona's group, if it has one.
    pub async fn group_info(&self) -> Result<Option<GroupInfo>> {
        if !self.inner.persona {
            return Ok(None);
        }
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| match s.group()? {
                Some(_) => info(s, &inner).map(Some),
                None => Ok(None),
            })
            .await
    }

    /// An invite for up to `max_uses` people, valid 7 days. With `manual`,
    /// an admin lets each of them in (`GroupAction::Approve`).
    pub async fn group_invite(&self, max_uses: u8, manual: bool) -> Result<String> {
        self.persona_only()?;
        let mut token = [0u8; 16];
        rand_core::OsRng.fill_bytes(&mut token);
        let bundle = self.inner.me().bundle.clone();
        self.inner
            .db_core(move |s| {
                let (g, r) = joined(s)?;
                let key = account_key(s)?;
                if !r.member(&key.public()).is_some_and(|(_, m)| m.role == Role::Admin) {
                    return Err(CoreError::NotGroupAdmin);
                }
                let mut routes = e2ee::current_routes(s)?;
                routes.version = 0;
                let transport = r.body.policy.transport;
                // An onion address only where the group allows direct connections.
                if !transport.direct() {
                    routes.address = None;
                }
                if routes.mailboxes.is_empty() && routes.address.is_none() {
                    return Err(CoreError::NoRoute);
                }
                let codes = s.relay_access()?;
                let mut relays: Vec<group::RelayHint> = Vec::new();
                for (address, _) in &routes.mailboxes {
                    if relays.iter().any(|h| h.address == *address) {
                        continue;
                    }
                    let code = codes.iter().find(|(a, ..)| a == address).and_then(|(_, c, _)| *c);
                    relays.push(group::RelayHint {
                        address: address.clone(),
                        code,
                    });
                }
                relays.truncate(group::MAX_SUGGESTED_RELAYS);
                let now = now_ms();
                let expires = now + group::INVITE_MAX_MS;
                let uses = max_uses.clamp(1, group::MAX_MEMBERS as u8);
                s.add_group_invite(&token, &g.group_id, uses, expires, manual, now)?;
                Ok(GroupInvite {
                    group_id: g.group_id,
                    name: r.body.name.clone(),
                    invite: Invite {
                        bundle,
                        list: e2ee::own_list(s)?,
                        token,
                        routes,
                    },
                    max_uses: uses,
                    expires_at_ms: expires,
                    manual,
                    transport,
                    relays,
                    signature: [0; 64],
                }
                .sign(&key)
                .encode())
            })
            .await
    }

    /// Asks to join the group of `code` as `my_name`. This persona must be new
    /// (no group yet). [`Event::GroupJoined`] follows once an admin lets us in.
    pub async fn join_group(&self, code: &str, my_name: &str) -> Result<String> {
        self.persona_only()?;
        let gi = GroupInvite::decode(code, now_ms())?;
        let my_name = my_name.trim().to_owned();
        if !group::valid_name(&my_name, group::MAX_NAME_CHARS) {
            return Err(CoreError::BadGroupName);
        }
        let admin = gi.invite.bundle.cert.account_id()?;
        if admin == self.inner.me().account_id {
            return Err(CoreError::SelfInvite);
        }
        let dev = invite::contact_device(&gi.invite.bundle, &gi.invite.routes, Some(gi.invite.token))?;
        // A group with direct connections: our onion address goes out with
        // our first routes, so the admin can answer that way.
        if gi.transport.direct() && self.inner.started.load(std::sync::atomic::Ordering::Relaxed) {
            self.inner
                .persona_direct
                .store(true, std::sync::atomic::Ordering::Relaxed);
            if self.inner.listener.lock().unwrap().is_none() {
                self.inner.start_listener().await?;
            }
        }
        let inner = self.inner.clone();
        let name = gi.name.clone();
        self.inner
            .db_core(move |s| {
                if s.group()?.is_some() {
                    return Err(CoreError::GroupExists);
                }
                s.atomic(|s| {
                    let now = now_ms();
                    s.add_group(
                        &GroupRow {
                            group_id: gi.group_id,
                            state: JOINING,
                            my_name: my_name.clone(),
                            inviter: Some(admin),
                            transport: transport_code(gi.transport),
                            direct: true,
                        },
                        now,
                    )?;
                    s.ensure_contact(&admin, "admin", now)?;
                    e2ee::apply_device_list(s, &admin, &gi.invite.bundle.cert.account_pub, &gi.invite.list)?;
                    if !s.upsert_contact_device(&admin, &dev, now)? {
                        return Err(CoreError::Internal("device belongs to another contact".into()));
                    }
                    e2ee::queue_routes(s, &inner, &admin, &[dev.device_id], now)?;
                    let join = Content::GroupJoin {
                        group_id: gi.group_id,
                        name: my_name,
                    };
                    e2ee::queue_control(s, &inner, &admin, &[dev.device_id], &join, now)?;
                    e2ee::sync_contact(s, &inner, &admin, None, now)
                })
            })
            .await?;
        self.inner.apply_group_transport().await?;
        self.inner.outbox_wake.notify_one();
        Ok(name)
    }

    /// Our own onion service in a group with direct connections (docs/GROUPS.md
    /// §8.1): off, other members send through our relays. Tor-only groups need it.
    pub async fn group_set_direct(&self, on: bool) -> Result<()> {
        self.persona_only()?;
        self.inner
            .db_core(move |s| {
                let g = s.group()?.ok_or(CoreError::NoGroup)?;
                if !on && transport_of(g.transport) == Transport::Tor {
                    return Err(CoreError::GroupNeedsDirect);
                }
                s.set_group_direct(&g.group_id, on)?;
                Ok(())
            })
            .await?;
        self.inner.apply_group_transport().await
    }

    /// Sends `text` to every member (each copy on its own, docs/GROUPS.md §4).
    pub async fn group_send(&self, text: &str) -> Result<Uuid> {
        self.persona_only()?;
        if text.len() > MAX_TEXT_BYTES {
            return Err(CoreError::TooLong);
        }
        let body = text.as_bytes().to_vec();
        let inner = self.inner.clone();
        let id = Uuid::new_v4();
        self.inner
            .db_core(move |s| {
                let (g, r) = joined(s)?;
                let me = my_key(&inner);
                let Some((_, mine)) = r.member(&me) else {
                    return Err(CoreError::GroupLeft);
                };
                if mine.suspended.is_some() {
                    return Err(CoreError::GroupSuspended);
                }
                if mine.muted(clock(&inner)) {
                    return Err(CoreError::GroupMuted);
                }
                let gone: HashSet<_> = leaving(s, &g.group_id)?.into_iter().map(|l| l.account).collect();
                let targets = devices_of(s, &r, &me, |m| receiving(m, &gone))?;
                let now = now_ms();
                let hlc = inner.hlc.lock().unwrap().tick(now);
                let ident = inner.me();
                s.atomic(|s| {
                    let seq = s.next_group_seq(&g.group_id)?;
                    s.put_group_sent(&id, seq)?;
                    s.insert_outgoing(
                        MessageKind::Text,
                        id,
                        &g.group_id,
                        &ident.account_id,
                        &ident.device_id,
                        &body,
                        now,
                        hlc,
                        &targets,
                    )?;
                    Ok::<_, CoreError>(())
                })?;
                Ok(())
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(id)
    }

    /// Sends a file to every member (at most the group's `file_max_mib`).
    pub async fn group_send_file(&self, name: &str, data: Vec<u8>) -> Result<crate::FileInfo> {
        self.persona_only()?;
        let inner = self.inner.clone();
        let size = data.len() as u64;
        let (gid, targets) = self
            .inner
            .db_core(move |s| {
                let (g, r) = joined(s)?;
                let me = my_key(&inner);
                let Some((_, mine)) = r.member(&me) else {
                    return Err(CoreError::GroupLeft);
                };
                if mine.suspended.is_some() {
                    return Err(CoreError::GroupSuspended);
                }
                if mine.muted(clock(&inner)) {
                    return Err(CoreError::GroupMuted);
                }
                if size > r.body.policy.file_max_mib as u64 * 1024 * 1024 {
                    return Err(CoreError::GroupFileTooLarge(r.body.policy.file_max_mib));
                }
                let gone: HashSet<_> = leaving(s, &g.group_id)?.into_iter().map(|l| l.account).collect();
                Ok((g.group_id, devices_of(s, &r, &me, |m| receiving(m, &gone))?))
            })
            .await?;
        self.queue_file(gid, targets, name, data, true).await
    }

    /// Offers members of this group (`names`, or all if empty) an invite to
    /// another group, made by another persona of ours (docs/GROUPS.md §7.3).
    /// Returns how many members it went to.
    pub async fn group_offer(&self, code: &str, names: Vec<String>) -> Result<usize> {
        self.persona_only()?;
        let gi = GroupInvite::decode(code, crate::now_ms())?;
        let code = code.trim().to_owned();
        let inner = self.inner.clone();
        let n = self
            .inner
            .db_core(move |s| {
                let (g, r) = joined(s)?;
                let me = my_key(&inner);
                for n in &names {
                    if r.member_by_name(n).is_none() {
                        return Err(CoreError::UnknownMember(n.clone()));
                    }
                }
                let chosen = |m: &Member| names.is_empty() || names.contains(&m.name);
                let count = r.body.members.iter().filter(|m| m.account != me && chosen(m)).count();
                let mut targets = devices_of(s, &r, &me, chosen)?;
                // Not to our own other devices: the offer is for the others.
                let own = e2ee::own_devices(s)?;
                targets.retain(|d| !own.contains(d));
                let offer = Content::GroupOffer {
                    group_id: g.group_id,
                    name: gi.name,
                    code,
                };
                queue(s, &inner, &g.group_id, &targets, &offer, crate::now_ms())?;
                Ok(count)
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(n)
    }

    /// The group's files, oldest first.
    pub async fn group_files(&self) -> Result<Vec<crate::FileInfo>> {
        self.persona_only()?;
        self.inner
            .db_core(|s| {
                let g = s.group()?.ok_or(CoreError::NoGroup)?;
                let list = s.conversation_files(&g.group_id)?;
                Ok(list.iter().filter_map(|(m, f)| crate::FileInfo::new(m, f)).collect())
            })
            .await
    }

    /// The newest `limit` group messages, oldest first, with the sender's
    /// name (`None`: sent by us).
    pub async fn group_history(&self, limit: u32) -> Result<Vec<(StoredMessage, Option<String>)>> {
        self.persona_only()?;
        let me = self.inner.me().account_id;
        self.inner
            .db_core(move |s| {
                let g = s.group()?.ok_or(CoreError::NoGroup)?;
                let r = latest(s, &g.group_id)?;
                let msgs = s.history(&g.group_id, limit)?;
                Ok(msgs
                    .into_iter()
                    .map(|m| {
                        let from = (m.sender_account != me).then(|| {
                            r.as_ref()
                                .and_then(|r| r.member_by_id(&m.sender_account).map(|(_, x)| x.name.clone()))
                                .unwrap_or_else(|| crate::short_hex(&m.sender_account))
                        });
                        (m, from)
                    })
                    .collect())
            })
            .await
    }

    /// An admin action (docs/GROUPS.md §5.1).
    pub async fn group_admin(&self, action: GroupAction) -> Result<Vec<Change>> {
        self.persona_only()?;
        let inner = self.inner.clone();
        let changes = self
            .inner
            .db_core(move |s| {
                let now = now_ms();
                let (g, r) = joined(s)?;
                let find = |name: &str| -> Result<Member> {
                    r.member_by_name(name)
                        .map(|(_, m)| m.clone())
                        .ok_or_else(|| CoreError::UnknownMember(name.to_owned()))
                };
                let mut set = |name: &str, f: MemberEdit| -> Result<Vec<Change>> {
                    let target = find(name)?.account;
                    let me = my_key(&inner);
                    change(s, &inner, None, now, move |b, _| {
                        let at = b.at;
                        let m = b
                            .members
                            .iter_mut()
                            .find(|m| m.account == target)
                            .ok_or(CoreError::Group(GroupError::Invalid("member left")))?;
                        f(m, at, me);
                        Ok(())
                    })
                };
                match action {
                    GroupAction::Mute { name, minutes } => set(
                        &name,
                        Box::new(move |m, at, _| m.muted_until = Some(at + minutes.clamp(1, group::MUTE_MAX_MIN))),
                    ),
                    GroupAction::Unmute { name } => set(&name, Box::new(|m, _, _| m.muted_until = None)),
                    GroupAction::Suspend { name } => set(
                        &name,
                        Box::new(|m, at, me| m.suspended = Some(Suspension { by: me, at })),
                    ),
                    GroupAction::Reinstate { name } => set(&name, Box::new(|m, _, _| m.suspended = None)),
                    GroupAction::Rename { name } => {
                        let name = name.trim().to_owned();
                        if !group::valid_name(&name, group::MAX_GROUP_NAME_CHARS) {
                            return Err(CoreError::BadGroupName);
                        }
                        change(s, &inner, None, now, move |b, _| {
                            b.name = name;
                            Ok(())
                        })
                    }
                    GroupAction::Approve { name } | GroupAction::Reject { name }
                        if !s.group_requests(&g.group_id)?.iter().any(|q| q.name == name) =>
                    {
                        Err(CoreError::UnknownMember(name))
                    }
                    GroupAction::Approve { name } => {
                        let q = s
                            .group_requests(&g.group_id)?
                            .into_iter()
                            .find(|q| q.name == name)
                            .ok_or(CoreError::UnknownMember(name))?;
                        s.atomic(|s| admit(s, &inner, &q.account_id, &q.name, now))
                    }
                    GroupAction::Reject { name } => {
                        if let Some(q) = s.group_requests(&g.group_id)?.into_iter().find(|q| q.name == name) {
                            s.remove_group_request(&g.group_id, &q.account_id)?;
                            s.remove_contact(&q.account_id)?;
                        }
                        Ok(Vec::new())
                    }
                }
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(changes)
    }

    /// Leaves the group: a signed leave to every member. The persona stays,
    /// read-only, until deleted.
    pub async fn group_leave(&self) -> Result<()> {
        self.persona_only()?;
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| {
                let (g, r) = joined(s)?;
                let key = account_key(s)?;
                let leave = Leave::sign(&key, g.group_id, clock(&inner));
                let me = key.public();
                s.atomic(|s| {
                    let targets = devices_of(s, &r, &me, |_| true)?;
                    queue(
                        s,
                        &inner,
                        &g.group_id,
                        &targets,
                        &Content::GroupLeave(leave.clone()),
                        now_ms(),
                    )?;
                    s.put_group_leave(&g.group_id, &me, &postcard::to_stdvec(&leave)?)?;
                    s.set_group_state(&g.group_id, LEFT)?;
                    Ok::<_, CoreError>(())
                })?;
                Ok(())
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(())
    }
}

fn info(s: &Store, inner: &Inner) -> Result<GroupInfo> {
    let g = s.group()?.ok_or(CoreError::NoGroup)?;
    let r = latest(s, &g.group_id)?;
    let me = my_key(inner);
    let gone: HashSet<_> = leaving(s, &g.group_id)?.into_iter().map(|l| l.account).collect();
    let now = clock(inner);
    let members = r
        .as_ref()
        .map(|r| {
            r.body
                .members
                .iter()
                .map(|m| MemberInfo {
                    name: m.name.clone(),
                    fingerprint: group::fingerprint(&m.account),
                    admin: m.role == Role::Admin,
                    me: m.account == me,
                    muted_until_ms: m.muted_until.filter(|t| *t > now).map(|t| t * 60_000),
                    suspended: m.suspended.is_some(),
                    leaving: gone.contains(&m.account),
                })
                .collect()
        })
        .unwrap_or_default();
    let my_name = r
        .as_ref()
        .and_then(|r| r.member(&me).map(|(_, m)| m.name.clone()))
        .unwrap_or_else(|| g.my_name.clone());
    Ok(GroupInfo {
        name: r.as_ref().map(|r| r.body.name.clone()).unwrap_or_default(),
        transport: r.as_ref().map(|r| r.body.policy.transport).unwrap_or_default(),
        policy: r.as_ref().map(|r| r.body.policy.clone()).unwrap_or_default(),
        state: match g.state {
            JOINING => GroupState::Joining,
            LEFT => GroupState::Left,
            _ => GroupState::Member,
        },
        me: my_name,
        version: r.as_ref().map_or(0, |r| r.body.version),
        members,
        direct: wants_onion(Some(&g)),
        requests: s
            .group_requests(&g.group_id)?
            .into_iter()
            .filter(|q| q.manual)
            .map(|q| q.name)
            .collect(),
    })
}
