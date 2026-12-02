//! Groups (docs/GROUPS.md): the roster, its signatures and the rules for
//! accepting a new version. Pure logic: what is stored and sent lives in
//! `group_ops`.
//!
//! Times in rosters are whole minutes since the Unix epoch. A member's
//! *rank* is its position in `members` (0 = earliest).

use crate::invite::{InviteError, decode_b64, encode_b64};
use crate::{Invite, now_ms};
use sealtor_crypto::{AccountKey, sig_bytes, verify_statement};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_MEMBERS: usize = 50;
/// Longest member name.
pub const MAX_NAME_CHARS: usize = 32;
/// Longest group name.
pub const MAX_GROUP_NAME_CHARS: usize = 64;
/// An admin mutes for at most this long at a time (renewable).
pub const MUTE_MAX_MIN: u64 = 24 * 60;
/// A suspended member may be dropped from the roster after this long.
pub const SUSPENSION_MIN: u64 = 7 * 24 * 60;
/// A roster's time may be this far ahead of the receiver's clock.
pub const FUTURE_SLACK_MIN: u64 = 60;
/// Longest validity of a group invite.
pub const INVITE_MAX_MS: u64 = 7 * 24 * 3600 * 1000;
/// Relays an invite may suggest, and the longest address.
pub const MAX_SUGGESTED_RELAYS: usize = 8;
const MAX_RELAY_ADDRESS: usize = 128;

const ROSTER_TAG: &[u8] = b"sealtor-roster-v1";
const LEAVE_TAG: &[u8] = b"sealtor-group-leave-v1";
const INVITE_TAG: &[u8] = b"sealtor-group-invite-v1";
const INVITE_PREFIX: &str = "sealtor-group1:";

pub fn now_min() -> u64 {
    now_ms() / 60_000
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    #[error("bad signature")]
    BadSignature,
    #[error("not the next version")]
    NotNext,
    #[error("time out of range")]
    BadTime,
    #[error("signed by someone who may not make this change")]
    NotAllowed,
    #[error("members were reordered")]
    Reordered,
    #[error("invalid roster: {0}")]
    Invalid(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Admin,
    Member,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suspension {
    /// The admin who suspended the member.
    pub by: [u8; 32],
    pub at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    /// The member's persona account key.
    pub account: [u8; 32],
    pub name: String,
    pub role: Role,
    /// When the member joined (minutes).
    pub since: u64,
    pub muted_until: Option<u64>,
    pub suspended: Option<Suspension>,
}

impl Member {
    pub fn muted(&self, now_min: u64) -> bool {
        self.muted_until.is_some_and(|t| t > now_min)
    }
}

/// How copies travel between members (docs/GROUPS.md §8.1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// Always through relays: members never see when others are online.
    #[default]
    Relay,
    /// Directly (onion to onion) between members who are both online,
    /// through relays otherwise.
    Mixed,
    /// Only directly: no relay needed, but both must be online.
    Tor,
}

impl Transport {
    /// Members may have onion addresses.
    pub fn direct(self) -> bool {
        self != Transport::Relay
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub file_max_mib: u8,
    pub admin_removals_per_day: u8,
    pub vote_wait_hours: u16,
    pub transport: Transport,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            file_max_mib: 2,
            admin_removals_per_day: 5,
            vote_wait_hours: 72,
            transport: Transport::Relay,
        }
    }
}

/// "I leave the group", signed by the member; the evidence that lets an
/// admin drop it from the roster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Leave {
    pub group_id: [u8; 16],
    pub account: [u8; 32],
    pub at: u64,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl Leave {
    fn payload(group_id: &[u8; 16], account: &[u8; 32], at: u64) -> Vec<u8> {
        let mut p = LEAVE_TAG.to_vec();
        p.extend_from_slice(group_id);
        p.extend_from_slice(account);
        p.extend_from_slice(&at.to_be_bytes());
        p
    }

    pub fn sign(key: &AccountKey, group_id: [u8; 16], at: u64) -> Self {
        let account = key.public();
        Self {
            group_id,
            account,
            at,
            signature: key.sign_statement(&Self::payload(&group_id, &account, at)),
        }
    }

    pub fn verify(&self) -> bool {
        verify_statement(
            &self.account,
            &Self::payload(&self.group_id, &self.account, self.at),
            &self.signature,
        )
        .is_ok()
    }
}

/// Everything a roster says, without its proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterBody {
    pub group_id: [u8; 16],
    pub version: u64,
    pub at: u64,
    pub name: String,
    pub members: Vec<Member>,
    pub policy: Policy,
    /// Leaves of the members dropped in this version (evidence).
    pub departures: Vec<Leave>,
    /// Admins frozen by a proposal against them (docs/GROUPS.md §6.1).
    pub frozen: Vec<Frozen>,
}

/// An admin who may sign nothing until `until` (minutes), because a third
/// of the electorate supports a proposal to demote or remove it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Frozen {
    pub admin: [u8; 32],
    pub until: u64,
    /// The proposal (its hash); a certificate for it ends the freeze.
    pub proposal: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Proof {
    /// Signed by an admin of the previous version (of this one, for version 1).
    Admin {
        signer: [u8; 32],
        #[serde(with = "sig_bytes")]
        signature: [u8; 64],
    },
    /// A proposal that passed (docs/GROUPS.md §6): anyone may publish it.
    Vote(Box<crate::vote::Certificate>),
    /// A third of the electorate against an admin: it is frozen.
    Freeze(Box<crate::vote::Certificate>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    pub body: RosterBody,
    pub proof: Proof,
}

/// Names a roster version in every group message (docs/GROUPS.md §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterRef {
    pub version: u64,
    pub hash: [u8; 8],
}

fn signed_bytes(body: &RosterBody) -> Vec<u8> {
    let mut p = ROSTER_TAG.to_vec();
    p.extend_from_slice(&body.group_id);
    p.extend_from_slice(&body.version.to_be_bytes());
    p.extend_from_slice(&postcard::to_stdvec(body).expect("serialization cannot fail"));
    p
}

impl Roster {
    pub fn sign(body: RosterBody, key: &AccountKey) -> Self {
        let signature = key.sign_statement(&signed_bytes(&body));
        Self {
            body,
            proof: Proof::Admin {
                signer: key.public(),
                signature,
            },
        }
    }

    /// The admin who signed it (`None` for a vote or a freeze).
    pub fn signer(&self) -> Option<[u8; 32]> {
        match &self.proof {
            Proof::Admin { signer, .. } => Some(*signer),
            Proof::Vote(_) | Proof::Freeze(_) => None,
        }
    }

    /// The admin signature, if it is signed by one.
    fn signature_ok(&self) -> bool {
        match &self.proof {
            Proof::Admin { signer, signature } => {
                verify_statement(signer, &signed_bytes(&self.body), signature).is_ok()
            }
            Proof::Vote(_) | Proof::Freeze(_) => false,
        }
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(postcard::to_stdvec(self).expect("serialization cannot fail")).into()
    }

    pub fn reference(&self) -> RosterRef {
        let mut hash = [0u8; 8];
        hash.copy_from_slice(&self.hash()[..8]);
        RosterRef {
            version: self.body.version,
            hash,
        }
    }

    /// Rank and entry of a member.
    pub fn member(&self, account: &[u8; 32]) -> Option<(usize, &Member)> {
        self.body
            .members
            .iter()
            .enumerate()
            .find(|(_, m)| m.account == *account)
    }

    /// Rank and entry of a member by account id (`H16`).
    pub fn member_by_id(&self, id: &[u8; 16]) -> Option<(usize, &Member)> {
        self.body
            .members
            .iter()
            .enumerate()
            .find(|(_, m)| m.account[..16] == id[..])
    }

    pub fn member_by_name(&self, name: &str) -> Option<(usize, &Member)> {
        self.body.members.iter().enumerate().find(|(_, m)| m.name == name)
    }

    /// The body of the next version: same members and settings, now.
    pub fn next_body(&self, now_min: u64) -> RosterBody {
        let at = now_min.max(self.body.at);
        RosterBody {
            version: self.body.version + 1,
            at,
            departures: Vec::new(),
            frozen: still_frozen(&self.body.frozen, at),
            ..self.body.clone()
        }
    }

    /// Whether `admin` is frozen at `at`.
    pub fn frozen(&self, admin: &[u8; 32], at: u64) -> bool {
        self.body.frozen.iter().any(|f| f.admin == *admin && f.until > at)
    }
}

/// 1–`max` characters, no control characters, no surrounding spaces.
pub fn valid_name(name: &str, max: usize) -> bool {
    let n = name.chars().count();
    n > 0 && n <= max && name.trim() == name && !name.chars().any(char::is_control)
}

/// `name`, or `name 2`, `name 3`, … if a member already has it.
pub fn free_name(r: &RosterBody, name: &str) -> String {
    let mut candidate = name.to_owned();
    let mut n = 2;
    while r.members.iter().any(|m| m.name == candidate) {
        let suffix = format!(" {n}");
        let keep = MAX_NAME_CHARS - suffix.chars().count();
        candidate = name.chars().take(keep).collect::<String>() + &suffix;
        n += 1;
    }
    candidate
}

fn check_shape(b: &RosterBody) -> Result<(), GroupError> {
    if b.members.is_empty() || b.members.len() > MAX_MEMBERS {
        return Err(GroupError::Invalid("member count"));
    }
    if !valid_name(&b.name, MAX_GROUP_NAME_CHARS) {
        return Err(GroupError::Invalid("group name"));
    }
    for (i, m) in b.members.iter().enumerate() {
        if !valid_name(&m.name, MAX_NAME_CHARS) {
            return Err(GroupError::Invalid("member name"));
        }
        if b.members[..i]
            .iter()
            .any(|o| o.account == m.account || o.name == m.name)
        {
            return Err(GroupError::Invalid("duplicate member"));
        }
        if m.since > b.at {
            return Err(GroupError::Invalid("member from the future"));
        }
    }
    if !b.members.iter().any(|m| m.role == Role::Admin) && b.version == 1 {
        return Err(GroupError::Invalid("no admin"));
    }
    Ok(())
}

/// A new group: version 1, its creator as the only member and admin.
pub fn check_genesis(r: &Roster) -> Result<(), GroupError> {
    let b = &r.body;
    check_shape(b)?;
    if b.version != 1 || b.members.len() != 1 || !b.departures.is_empty() {
        return Err(GroupError::Invalid("not a new group"));
    }
    let m = &b.members[0];
    if m.role != Role::Admin || Some(m.account) != r.signer() || m.muted_until.is_some() || m.suspended.is_some() {
        return Err(GroupError::NotAllowed);
    }
    if !r.signature_ok() {
        return Err(GroupError::BadSignature);
    }
    Ok(())
}

/// The first roster a newcomer accepts (from the `Welcome`): trusted like an
/// invite, it only has to be well formed, signed by one of its admins, and
/// list the newcomer.
pub fn check_welcome(r: &Roster, me: &[u8; 32], now_min: u64) -> Result<(), GroupError> {
    check_shape(&r.body)?;
    if r.body.at > now_min + FUTURE_SLACK_MIN {
        return Err(GroupError::BadTime);
    }
    if r.member(me).is_none() {
        return Err(GroupError::Invalid("the newcomer is not in it"));
    }
    // A version made by a vote carries no admin signature; the admin who
    // sends it vouches for it, as for the invite.
    let Some(signer) = r.signer() else {
        return Ok(());
    };
    match r.member(&signer) {
        Some((_, m)) if m.role == Role::Admin && m.suspended.is_none() => {}
        _ => return Err(GroupError::NotAllowed),
    }
    if !r.signature_ok() {
        return Err(GroupError::BadSignature);
    }
    Ok(())
}

/// Freezes still running at `at`.
pub(crate) fn still_frozen(frozen: &[Frozen], at: u64) -> Vec<Frozen> {
    frozen.iter().filter(|f| f.until > at).cloned().collect()
}

/// What changed between two accepted versions (for people to read).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Joined {
        name: String,
    },
    Left {
        name: String,
    },
    Removed {
        name: String,
    },
    Muted {
        name: String,
        until_min: u64,
    },
    Unmuted {
        name: String,
    },
    Suspended {
        name: String,
        by: String,
    },
    Reinstated {
        name: String,
    },
    Renamed {
        name: String,
    },
    Promoted {
        name: String,
    },
    Demoted {
        name: String,
    },
    /// An admin may sign nothing until the vote on it closes.
    Frozen {
        name: String,
    },
    PolicyChanged,
}

/// Accepts `next` after `prev` (docs/GROUPS.md §5.2): signed by an admin of
/// `prev` within an admin's rights (§5.1), or made by a vote (§6) on a
/// proposal against roster `base`, with `vetoes` the vetoes known for it.
pub fn check_next(
    prev: &Roster,
    next: &Roster,
    now_min: u64,
    base: Option<&Roster>,
    vetoes: &[crate::vote::Ballot],
) -> Result<Vec<Change>, GroupError> {
    let (p, n) = (&prev.body, &next.body);
    if n.group_id != p.group_id || n.version != p.version + 1 {
        return Err(GroupError::NotNext);
    }
    if n.at < p.at || n.at > now_min + FUTURE_SLACK_MIN {
        return Err(GroupError::BadTime);
    }
    check_shape(n)?;
    match &next.proof {
        Proof::Admin { .. } => check_admin(prev, next),
        Proof::Vote(cert) => crate::vote::check_vote(prev, next, cert, base, vetoes, now_min),
        Proof::Freeze(cert) => crate::vote::check_freeze(prev, next, cert, base, now_min),
    }
}

/// An admin's change (docs/GROUPS.md §5.1).
fn check_admin(prev: &Roster, next: &Roster) -> Result<Vec<Change>, GroupError> {
    let (p, n) = (&prev.body, &next.body);
    if n.policy != p.policy {
        return Err(GroupError::NotAllowed);
    }
    let signer = next.signer().ok_or(GroupError::NotAllowed)?;
    let (signer_rank, signer_entry) = prev.member(&signer).ok_or(GroupError::NotAllowed)?;
    if signer_entry.role != Role::Admin || signer_entry.suspended.is_some() || prev.frozen(&signer, n.at) {
        return Err(GroupError::NotAllowed);
    }
    if n.frozen != still_frozen(&p.frozen, n.at) {
        return Err(GroupError::NotAllowed);
    }
    if !next.signature_ok() {
        return Err(GroupError::BadSignature);
    }
    let name_of = |a: &[u8; 32]| prev.member(a).map(|(_, m)| m.name.clone()).unwrap_or_default();

    // Order: the members kept, in their old order, then the new ones.
    let mut last_rank = None;
    let mut kept = 0;
    for (i, m) in n.members.iter().enumerate() {
        if let Some((rank, _)) = prev.member(&m.account) {
            if i != kept || last_rank.is_some_and(|l| rank <= l) {
                return Err(GroupError::Reordered);
            }
            last_rank = Some(rank);
            kept += 1;
        }
    }

    let mut changes = Vec::new();
    // Members dropped: left (with their signed Leave), or suspended long enough.
    for old in &p.members {
        if next.member(&old.account).is_some() {
            continue;
        }
        let left = n
            .departures
            .iter()
            .any(|l| l.account == old.account && l.group_id == n.group_id && l.verify());
        let expired = old.suspended.as_ref().is_some_and(|s| s.at + SUSPENSION_MIN <= n.at);
        if left {
            changes.push(Change::Left { name: old.name.clone() });
        } else if expired {
            changes.push(Change::Removed { name: old.name.clone() });
        } else {
            return Err(GroupError::NotAllowed);
        }
    }
    if n.departures
        .iter()
        .any(|l| next.member(&l.account).is_some() || prev.member(&l.account).is_none())
    {
        return Err(GroupError::Invalid("departure of someone not leaving"));
    }

    for (i, m) in n.members.iter().enumerate() {
        let Some((rank, old)) = prev.member(&m.account) else {
            // A newcomer: an ordinary member, just joined, with nothing set.
            if i < kept || m.role != Role::Member || m.since < p.at || m.muted_until.is_some() || m.suspended.is_some()
            {
                return Err(GroupError::NotAllowed);
            }
            changes.push(Change::Joined { name: m.name.clone() });
            continue;
        };
        if m.role != old.role || m.since != old.since || m.name != old.name {
            return Err(GroupError::NotAllowed);
        }
        let touched = m.muted_until != old.muted_until || m.suspended != old.suspended;
        // Admins act only on ordinary members who joined after them.
        if touched && (rank <= signer_rank || old.role != Role::Member) {
            return Err(GroupError::NotAllowed);
        }
        if m.muted_until != old.muted_until {
            match m.muted_until {
                Some(t) if t > n.at + MUTE_MAX_MIN => return Err(GroupError::NotAllowed),
                Some(t) => changes.push(Change::Muted {
                    name: m.name.clone(),
                    until_min: t,
                }),
                None => changes.push(Change::Unmuted { name: m.name.clone() }),
            }
        }
        match (&old.suspended, &m.suspended) {
            (None, Some(s)) if s.by == signer && s.at == n.at => changes.push(Change::Suspended {
                name: m.name.clone(),
                by: name_of(&signer),
            }),
            (Some(_), None) => changes.push(Change::Reinstated { name: m.name.clone() }),
            (a, b) if a == b => {}
            _ => return Err(GroupError::NotAllowed),
        }
    }
    let recent = n
        .members
        .iter()
        .filter_map(|m| m.suspended.as_ref())
        .filter(|s| s.by == signer && s.at + 24 * 60 > n.at)
        .count();
    if recent > p.policy.admin_removals_per_day as usize {
        return Err(GroupError::NotAllowed);
    }
    if n.name != p.name {
        changes.push(Change::Renamed { name: n.name.clone() });
    }
    Ok(changes)
}

/// A relay an invite suggests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHint {
    pub address: String,
    /// The access code of a private relay.
    pub code: Option<sealtor_proto::AccessCode>,
}

/// A group invite (docs/GROUPS.md §7.1), signed by the admin's persona.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupInvite {
    pub group_id: [u8; 16],
    pub name: String,
    /// The admin persona's contact invite; its token may be used `max_uses` times.
    pub invite: Invite,
    pub max_uses: u8,
    pub expires_at_ms: u64,
    pub manual: bool,
    /// The group's transport, shown before joining.
    pub transport: Transport,
    /// Relays the newcomer may use (docs/GROUPS.md §8.2), with the access
    /// code of private ones.
    pub relays: Vec<RelayHint>,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl GroupInvite {
    fn payload(&self) -> Vec<u8> {
        let mut p = INVITE_TAG.to_vec();
        let unsigned = (
            &self.group_id,
            &self.name,
            &self.invite,
            self.max_uses,
            self.expires_at_ms,
            self.manual,
            self.transport,
            &self.relays,
        );
        p.extend_from_slice(&postcard::to_stdvec(&unsigned).expect("serialization cannot fail"));
        p
    }

    pub fn sign(mut self, key: &AccountKey) -> Self {
        self.signature = key.sign_statement(&self.payload());
        self
    }

    pub fn encode(&self) -> String {
        encode_b64(INVITE_PREFIX, self)
    }

    /// Decodes and checks the code: the inner invite's own checks, the
    /// signature of the account that invites, and the expiry.
    pub fn decode(s: &str, now_ms: u64) -> Result<Self, InviteError> {
        let gi: Self = decode_b64(INVITE_PREFIX, s)?;
        let inner = Invite::decode(&gi.invite.encode())?;
        if inner != gi.invite
            || verify_statement(&gi.invite.bundle.cert.account_pub, &gi.payload(), &gi.signature).is_err()
        {
            return Err(InviteError::BadSignature);
        }
        if gi.expires_at_ms <= now_ms
            || gi.max_uses == 0
            || !valid_name(&gi.name, MAX_GROUP_NAME_CHARS)
            || gi.relays.len() > MAX_SUGGESTED_RELAYS
            || gi.relays.iter().any(|r| {
                let a = &r.address;
                a.is_empty() || a.len() > MAX_RELAY_ADDRESS || a.chars().any(|c| c.is_control() || c.is_whitespace())
            })
        {
            return Err(InviteError::Malformed);
        }
        Ok(gi)
    }
}

/// A short, stable picture of an account key, shown next to member names so
/// look-alike names stand out (docs/GROUPS.md §5.2).
pub fn fingerprint(account: &[u8; 32]) -> String {
    const SYMBOLS: [&str; 64] = [
        "🦊", "🐢", "🐙", "🦉", "🐝", "🦋", "🐳", "🦀", "🐘", "🦒", "🐧", "🦜", "🐌", "🦔", "🐬", "🦩", "🌵", "🌻",
        "🍄", "🌲", "🍁", "🌙", "⭐", "🔥", "💧", "⚡", "❄", "🌈", "🍎", "🍋", "🍇", "🍒", "🥕", "🌽", "🥨", "🧀",
        "🎈", "🎲", "🎸", "🎺", "🚲", "⛵", "🚀", "🛸", "⚓", "🔑", "🔔", "📎", "✂", "📌", "🧲", "🧭", "⏰", "💎",
        "🎁", "🧩", "🪁", "🪐", "🗿", "🏔", "🌋", "🏝", "🌊", "🌪",
    ];
    let h = Sha256::digest(account);
    h[..4].iter().map(|b| SYMBOLS[(*b as usize) % 64]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chk(prev: &Roster, next: &Roster, now: u64) -> Result<Vec<Change>, GroupError> {
        check_next(prev, next, now, None, &[])
    }

    struct P {
        key: AccountKey,
    }

    impl P {
        fn new() -> Self {
            Self {
                key: AccountKey::generate(),
            }
        }
        fn pubkey(&self) -> [u8; 32] {
            self.key.public()
        }
        fn member(&self, name: &str, role: Role, since: u64) -> Member {
            Member {
                account: self.pubkey(),
                name: name.into(),
                role,
                since,
                muted_until: None,
                suspended: None,
            }
        }
    }

    fn genesis(admin: &P) -> Roster {
        Roster::sign(
            RosterBody {
                group_id: [7; 16],
                version: 1,
                at: 100,
                name: "club".into(),
                members: vec![admin.member("ann", Role::Admin, 100)],
                policy: Policy::default(),
                departures: vec![],
                frozen: vec![],
            },
            &admin.key,
        )
    }

    fn with(prev: &Roster, at: u64, f: impl FnOnce(&mut RosterBody)) -> RosterBody {
        let mut b = prev.next_body(at);
        f(&mut b);
        b
    }

    /// ann (admin) + bob + cat, at version 3.
    fn three() -> (P, P, P, Roster) {
        let (ann, bob, cat) = (P::new(), P::new(), P::new());
        let v1 = genesis(&ann);
        let v2 = Roster::sign(
            with(&v1, 110, |b| b.members.push(bob.member("bob", Role::Member, 110))),
            &ann.key,
        );
        let v3 = Roster::sign(
            with(&v2, 120, |b| b.members.push(cat.member("cat", Role::Member, 120))),
            &ann.key,
        );
        assert_eq!(chk(&v1, &v2, 200).unwrap(), vec![Change::Joined { name: "bob".into() }]);
        assert_eq!(chk(&v2, &v3, 200).unwrap(), vec![Change::Joined { name: "cat".into() }]);
        (ann, bob, cat, v3)
    }

    #[test]
    fn genesis_and_welcome() {
        let ann = P::new();
        let g = genesis(&ann);
        check_genesis(&g).unwrap();
        let other = P::new();
        let forged = Roster::sign(g.body.clone(), &other.key);
        assert_eq!(check_genesis(&forged), Err(GroupError::NotAllowed));

        let (_, bob, _, v3) = three();
        check_welcome(&v3, &bob.pubkey(), 200).unwrap();
        assert!(
            check_welcome(&v3, &P::new().pubkey(), 200).is_err(),
            "must list the newcomer"
        );
        assert_eq!(check_welcome(&v3, &bob.pubkey(), 10), Err(GroupError::BadTime));
        let mut tampered = v3.clone();
        tampered.body.name = "other".into();
        assert_eq!(
            check_welcome(&tampered, &bob.pubkey(), 200),
            Err(GroupError::BadSignature)
        );
    }

    #[test]
    fn only_admins_sign_and_versions_follow() {
        let (ann, bob, _, v3) = three();
        let by_member = Roster::sign(with(&v3, 130, |b| b.name = "mine".into()), &bob.key);
        assert_eq!(chk(&v3, &by_member, 200), Err(GroupError::NotAllowed));
        let outsider = Roster::sign(with(&v3, 130, |b| b.name = "x".into()), &P::new().key);
        assert_eq!(chk(&v3, &outsider, 200), Err(GroupError::NotAllowed));
        let skip = Roster::sign(
            RosterBody {
                version: 5,
                ..v3.next_body(130)
            },
            &ann.key,
        );
        assert_eq!(chk(&v3, &skip, 200), Err(GroupError::NotNext));
        let renamed = Roster::sign(with(&v3, 130, |b| b.name = "book club".into()), &ann.key);
        assert_eq!(
            chk(&v3, &renamed, 200).unwrap(),
            vec![Change::Renamed {
                name: "book club".into()
            }]
        );
        let mut tampered = renamed.clone();
        tampered.body.name = "evil".into();
        assert_eq!(chk(&v3, &tampered, 200), Err(GroupError::BadSignature));
    }

    #[test]
    fn times_must_move_forward_and_not_too_far() {
        let (ann, _, _, v3) = three();
        let back = Roster::sign(with(&v3, 130, |b| b.at = 50), &ann.key);
        assert_eq!(chk(&v3, &back, 200), Err(GroupError::BadTime));
        let future = Roster::sign(with(&v3, 500, |_| {}), &ann.key);
        assert_eq!(chk(&v3, &future, 200), Err(GroupError::BadTime));
    }

    #[test]
    fn nobody_reorders_or_edits_members() {
        let (ann, bob, _, v3b) = three();
        let swapped = Roster::sign(with(&v3b, 130, |b| b.members.swap(1, 2)), &ann.key);
        assert_eq!(chk(&v3b, &swapped, 200), Err(GroupError::Reordered));
        let renamed = Roster::sign(with(&v3b, 130, |b| b.members[1].name = "bobby".into()), &ann.key);
        assert_eq!(chk(&v3b, &renamed, 200), Err(GroupError::NotAllowed));
        let promoted = Roster::sign(with(&v3b, 130, |b| b.members[1].role = Role::Admin), &ann.key);
        assert_eq!(chk(&v3b, &promoted, 200), Err(GroupError::NotAllowed));
        let policy = Roster::sign(with(&v3b, 130, |b| b.policy.file_max_mib = 16), &ann.key);
        assert_eq!(chk(&v3b, &policy, 200), Err(GroupError::NotAllowed));
        let dropped = Roster::sign(
            with(&v3b, 130, |b| {
                b.members.remove(1);
            }),
            &ann.key,
        );
        assert_eq!(chk(&v3b, &dropped, 200), Err(GroupError::NotAllowed));
        let dup = Roster::sign(
            with(&v3b, 130, |b| b.members.push(bob.member("bob2", Role::Member, 130))),
            &ann.key,
        );
        assert!(chk(&v3b, &dup, 200).is_err());
    }

    #[test]
    fn newcomers_join_at_the_end_as_plain_members() {
        let (ann, _, _, v3) = three();
        let dan = P::new();
        let first = Roster::sign(
            with(&v3, 130, |b| b.members.insert(0, dan.member("dan", Role::Member, 130))),
            &ann.key,
        );
        assert!(chk(&v3, &first, 200).is_err());
        let as_admin = Roster::sign(
            with(&v3, 130, |b| b.members.push(dan.member("dan", Role::Admin, 130))),
            &ann.key,
        );
        assert_eq!(chk(&v3, &as_admin, 200), Err(GroupError::NotAllowed));
        let too_many = Roster::sign(
            with(&v3, 130, |b| {
                for i in 0..MAX_MEMBERS {
                    b.members.push(P::new().member(&format!("m{i}"), Role::Member, 130));
                }
            }),
            &ann.key,
        );
        assert!(chk(&v3, &too_many, 200).is_err());
    }

    #[test]
    fn mute_suspend_and_their_limits() {
        let (ann, bob, cat, v3) = three();
        let muted = Roster::sign(with(&v3, 130, |b| b.members[1].muted_until = Some(130 + 60)), &ann.key);
        assert_eq!(
            chk(&v3, &muted, 200).unwrap(),
            vec![Change::Muted {
                name: "bob".into(),
                until_min: 190
            }]
        );
        let too_long = Roster::sign(
            with(&v3, 130, |b| b.members[1].muted_until = Some(130 + MUTE_MAX_MIN + 1)),
            &ann.key,
        );
        assert_eq!(chk(&v3, &too_long, 200), Err(GroupError::NotAllowed));

        let suspended = Roster::sign(
            with(&v3, 130, |b| {
                b.members[2].suspended = Some(Suspension {
                    by: ann.pubkey(),
                    at: 130,
                })
            }),
            &ann.key,
        );
        assert_eq!(
            chk(&v3, &suspended, 200).unwrap(),
            vec![Change::Suspended {
                name: "cat".into(),
                by: "ann".into()
            }]
        );
        let forged_by = Roster::sign(
            with(&v3, 130, |b| {
                b.members[2].suspended = Some(Suspension {
                    by: bob.pubkey(),
                    at: 130,
                })
            }),
            &ann.key,
        );
        assert_eq!(chk(&v3, &forged_by, 200), Err(GroupError::NotAllowed));

        // Dropped only once the suspension is a week old.
        let early = Roster::sign(
            with(&suspended, 140, |b| {
                b.members.remove(2);
            }),
            &ann.key,
        );
        assert_eq!(chk(&suspended, &early, 200), Err(GroupError::NotAllowed));
        let at = 130 + SUSPENSION_MIN;
        let dropped = Roster::sign(
            with(&suspended, at, |b| {
                b.members.remove(2);
            }),
            &ann.key,
        );
        assert_eq!(
            chk(&suspended, &dropped, at).unwrap(),
            vec![Change::Removed { name: "cat".into() }]
        );
        let reinstated = Roster::sign(with(&suspended, 140, |b| b.members[2].suspended = None), &ann.key);
        assert_eq!(
            chk(&suspended, &reinstated, 200).unwrap(),
            vec![Change::Reinstated { name: "cat".into() }]
        );
        let _ = cat;
    }

    #[test]
    fn admins_act_only_on_later_plain_members() {
        // Two admins (only possible from the start in phase 2): ann (rank 0)
        // and bea (rank 1); then cy, a member.
        let (ann, bea, cy) = (P::new(), P::new(), P::new());
        let v1 = Roster::sign(
            RosterBody {
                group_id: [7; 16],
                version: 1,
                at: 100,
                name: "club".into(),
                members: vec![
                    ann.member("ann", Role::Admin, 100),
                    bea.member("bea", Role::Admin, 100),
                    cy.member("cy", Role::Member, 100),
                ],
                policy: Policy::default(),
                departures: vec![],
                frozen: vec![],
            },
            &ann.key,
        );
        let mute = |who: usize, key: &AccountKey| {
            Roster::sign(with(&v1, 130, |b| b.members[who].muted_until = Some(140)), key)
        };
        assert!(chk(&v1, &mute(2, &bea.key), 200).is_ok(), "a later member");
        assert_eq!(
            chk(&v1, &mute(0, &bea.key), 200),
            Err(GroupError::NotAllowed),
            "an earlier one"
        );
        assert_eq!(
            chk(&v1, &mute(1, &ann.key), 200),
            Err(GroupError::NotAllowed),
            "an admin"
        );
        assert_eq!(
            chk(&v1, &mute(0, &ann.key), 200),
            Err(GroupError::NotAllowed),
            "oneself"
        );
    }

    #[test]
    fn suspensions_per_day_are_capped() {
        let ann = P::new();
        let mut r = genesis(&ann);
        let others: Vec<P> = (0..7).map(|_| P::new()).collect();
        for (i, o) in others.iter().enumerate() {
            let next = Roster::sign(
                with(&r, 101 + i as u64, |b| {
                    b.members.push(o.member(&format!("m{i}"), Role::Member, 101 + i as u64))
                }),
                &ann.key,
            );
            chk(&r, &next, 200).unwrap();
            r = next;
        }
        for i in 1..=5 {
            let next = Roster::sign(
                with(&r, 120, |b| {
                    b.members[i].suspended = Some(Suspension {
                        by: ann.pubkey(),
                        at: 120,
                    })
                }),
                &ann.key,
            );
            chk(&r, &next, 200).unwrap();
            r = next;
        }
        let sixth = Roster::sign(
            with(&r, 120, |b| {
                b.members[6].suspended = Some(Suspension {
                    by: ann.pubkey(),
                    at: 120,
                })
            }),
            &ann.key,
        );
        assert_eq!(chk(&r, &sixth, 200), Err(GroupError::NotAllowed));
        // A day later it is fine again.
        let later = Roster::sign(
            with(&r, 120 + 24 * 60, |b| {
                b.members[6].suspended = Some(Suspension {
                    by: ann.pubkey(),
                    at: 120 + 24 * 60,
                })
            }),
            &ann.key,
        );
        chk(&r, &later, 120 + 24 * 60).unwrap();
    }

    #[test]
    fn leaving_needs_the_members_own_signature() {
        let (ann, bob, cat, v3) = three();
        let leave = Leave::sign(&bob.key, [7; 16], 130);
        assert!(leave.verify());
        let gone = Roster::sign(
            with(&v3, 130, |b| {
                b.members.remove(1);
                b.departures.push(leave.clone());
            }),
            &ann.key,
        );
        assert_eq!(chk(&v3, &gone, 200).unwrap(), vec![Change::Left { name: "bob".into() }]);
        // Someone else's signature does not count.
        let mut fake = Leave::sign(&cat.key, [7; 16], 130);
        fake.account = bob.pubkey();
        let forged = Roster::sign(
            with(&v3, 130, |b| {
                b.members.remove(1);
                b.departures.push(fake);
            }),
            &ann.key,
        );
        assert_eq!(chk(&v3, &forged, 200), Err(GroupError::NotAllowed));
        // A Leave for another group does not count either.
        let other_group = Leave::sign(&bob.key, [8; 16], 130);
        let wrong = Roster::sign(
            with(&v3, 130, |b| {
                b.members.remove(1);
                b.departures.push(other_group);
            }),
            &ann.key,
        );
        assert!(chk(&v3, &wrong, 200).is_err());
    }

    #[test]
    fn names() {
        let (_, _, _, v3) = three();
        assert_eq!(free_name(&v3.body, "bob"), "bob 2");
        assert_eq!(free_name(&v3.body, "dan"), "dan");
        assert!(!valid_name(" x", MAX_NAME_CHARS));
        assert!(!valid_name(&"x".repeat(33), MAX_NAME_CHARS));
        let f = fingerprint(&[1; 32]);
        assert_eq!(f, fingerprint(&[1; 32]));
        assert_ne!(f, fingerprint(&[2; 32]));
        assert!(f.chars().filter(|c| !c.is_ascii()).count() >= 4);
    }

    #[test]
    fn references_follow_the_content() {
        let (ann, _, _, v3) = three();
        let a = Roster::sign(with(&v3, 130, |b| b.name = "a".into()), &ann.key);
        let b = Roster::sign(with(&v3, 130, |b| b.name = "b".into()), &ann.key);
        assert_eq!(a.reference().version, b.reference().version);
        assert_ne!(a.reference().hash, b.reference().hash);
    }
}
