//! Votes (docs/GROUPS.md §6): proposals, yes votes and vetoes, counting, and
//! the rosters a passed proposal or a freeze produces. Pure logic.
//!
//! Times are minutes since the Unix epoch. *Rank* is the position in the
//! proposal's base roster (0 = earliest).

use crate::group::{
    Change, FUTURE_SLACK_MIN, Frozen, GroupError, MAX_GROUP_NAME_CHARS, Policy, Proof, Role, Roster, RosterBody,
    valid_name,
};
use sealtor_crypto::{AccountKey, sig_bytes, verify_statement};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

/// Voting lasts this long.
pub const VOTING_MIN: u64 = 7 * 24 * 60;
/// Then this long for late votes and vetoes to arrive, before counting.
pub const GRACE_MIN: u64 = 24 * 60;

const PROPOSAL_TAG: &[u8] = b"sealtor-group-proposal-v1";
const BALLOT_TAG: &[u8] = b"sealtor-group-ballot-v1";

/// What a vote can change (docs/GROUPS.md §5.1, the vote column).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Motion {
    /// Make a member an admin.
    Promote { member: [u8; 32] },
    /// Make an admin a plain member.
    Demote { member: [u8; 32] },
    /// Remove anyone, for good, at once.
    Remove { member: [u8; 32] },
    /// Lift a suspension.
    Reinstate { member: [u8; 32] },
    /// Rename the group.
    Rename { name: String },
    /// Change the group's settings (transport included).
    Policy { policy: Policy },
}

impl Motion {
    /// The member it is about, who cannot veto it.
    pub fn target(&self) -> Option<[u8; 32]> {
        match self {
            Motion::Promote { member }
            | Motion::Demote { member }
            | Motion::Remove { member }
            | Motion::Reinstate { member } => Some(*member),
            Motion::Rename { .. } | Motion::Policy { .. } => None,
        }
    }

    /// Two open proposals that a client never both votes yes on: about the
    /// same member, or both about the name, or both about the settings.
    pub fn conflicts(&self, other: &Motion) -> bool {
        match (self.target(), other.target()) {
            (Some(a), Some(b)) => a == b,
            (None, None) => std::mem::discriminant(self) == std::mem::discriminant(other),
            _ => false,
        }
    }

    /// The admin it would demote or remove, if any (such a proposal can freeze it).
    pub fn against_admin(&self, base: &Roster) -> Option<[u8; 32]> {
        match self {
            Motion::Demote { member } | Motion::Remove { member } => base
                .member(member)
                .filter(|(_, m)| m.role == Role::Admin)
                .map(|_| *member),
            _ => None,
        }
    }
}

fn valid_policy(p: &Policy) -> bool {
    (1..=16).contains(&p.file_max_mib) && p.admin_removals_per_day <= 50 && p.vote_wait_hours <= 30 * 24
}

/// Applies a motion to the body of the next roster. Fails if it no longer applies.
pub fn apply_motion(b: &mut RosterBody, motion: &Motion) -> Result<(), GroupError> {
    let stale = GroupError::Invalid("the proposal no longer applies");
    let find = |b: &mut RosterBody, a: &[u8; 32]| b.members.iter().position(|m| m.account == *a);
    match motion {
        Motion::Promote { member } => {
            let i = find(b, member).ok_or(stale.clone())?;
            let m = &mut b.members[i];
            if m.role != Role::Member || m.suspended.is_some() {
                return Err(stale);
            }
            m.role = Role::Admin;
        }
        Motion::Demote { member } => {
            let i = find(b, member).ok_or(stale.clone())?;
            if b.members[i].role != Role::Admin {
                return Err(stale);
            }
            b.members[i].role = Role::Member;
        }
        Motion::Remove { member } => {
            let i = find(b, member).ok_or(stale.clone())?;
            b.members.remove(i);
            if b.members.is_empty() {
                return Err(stale);
            }
        }
        Motion::Reinstate { member } => {
            let i = find(b, member).ok_or(stale.clone())?;
            if b.members[i].suspended.take().is_none() {
                return Err(stale);
            }
        }
        Motion::Rename { name } => {
            if !valid_name(name, MAX_GROUP_NAME_CHARS) || *name == b.name {
                return Err(stale);
            }
            b.name = name.clone();
        }
        Motion::Policy { policy } => {
            if !valid_policy(policy) || *policy == b.policy {
                return Err(stale);
            }
            b.policy = policy.clone();
        }
    }
    Ok(())
}

/// A proposal, signed by the member who makes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub group_id: [u8; 16],
    /// The roster version whose members vote (its electorate).
    pub base_version: u64,
    pub motion: Motion,
    pub proposer: [u8; 32],
    pub created_at: u64,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl Proposal {
    fn payload(&self) -> Vec<u8> {
        let mut p = PROPOSAL_TAG.to_vec();
        let unsigned = (
            &self.group_id,
            self.base_version,
            &self.motion,
            &self.proposer,
            self.created_at,
        );
        p.extend_from_slice(&postcard::to_stdvec(&unsigned).expect("serialization cannot fail"));
        p
    }

    pub fn sign(key: &AccountKey, group_id: [u8; 16], base_version: u64, motion: Motion, created_at: u64) -> Self {
        let mut p = Self {
            group_id,
            base_version,
            motion,
            proposer: key.public(),
            created_at,
            signature: [0; 64],
        };
        p.signature = key.sign_statement(&p.payload());
        p
    }

    pub fn verify(&self) -> bool {
        verify_statement(&self.proposer, &self.payload(), &self.signature).is_ok()
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(postcard::to_stdvec(self).expect("serialization cannot fail")).into()
    }

    /// Votes count until then.
    pub fn deadline(&self) -> u64 {
        self.created_at + VOTING_MIN
    }

    /// Counted from then on.
    pub fn closes(&self) -> u64 {
        self.deadline() + GRACE_MIN
    }
}

/// A yes vote or a veto, signed by the voter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ballot {
    pub proposal: [u8; 32],
    pub voter: [u8; 32],
    pub veto: bool,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

impl Ballot {
    fn payload(proposal: &[u8; 32], voter: &[u8; 32], veto: bool) -> Vec<u8> {
        let mut p = BALLOT_TAG.to_vec();
        p.extend_from_slice(proposal);
        p.extend_from_slice(voter);
        p.push(veto as u8);
        p
    }

    pub fn sign(key: &AccountKey, proposal: [u8; 32], veto: bool) -> Self {
        let voter = key.public();
        Self {
            proposal,
            voter,
            veto,
            signature: key.sign_statement(&Self::payload(&proposal, &voter, veto)),
        }
    }

    pub fn verify(&self) -> bool {
        verify_statement(
            &self.voter,
            &Self::payload(&self.proposal, &self.voter, self.veto),
            &self.signature,
        )
        .is_ok()
    }
}

/// A proposal and the yes votes that pass it (or freeze an admin).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Certificate {
    pub proposal: Proposal,
    pub votes: Vec<Ballot>,
}

/// The members of `base` who may vote: those who joined at least
/// `vote_wait_hours` before the proposal, suspended members included.
pub fn electorate(base: &Roster, p: &Proposal) -> Vec<[u8; 32]> {
    let wait = base.body.policy.vote_wait_hours as u64 * 60;
    base.body
        .members
        .iter()
        .filter(|m| m.since + wait <= p.created_at)
        .map(|m| m.account)
        .collect()
}

/// `⌈e × num / den⌉`, and never less than one vote.
fn share(e: usize, num: usize, den: usize) -> usize {
    (e * num).div_ceil(den).max(1)
}

/// Yes votes needed to pass: two-thirds, five-sixths after a veto.
pub fn yes_needed(electorate: usize, vetoed: bool) -> usize {
    if vetoed {
        share(electorate, 5, 6)
    } else {
        share(electorate, 2, 3)
    }
}

/// Yes votes on a proposal against an admin that freeze it: a third.
pub fn freeze_needed(electorate: usize) -> usize {
    share(electorate, 1, 3)
}

/// Whether `voter` may veto: in the electorate, joined before the proposer,
/// and not the member the proposal is about.
pub fn may_veto(base: &Roster, p: &Proposal, voter: &[u8; 32]) -> bool {
    let (Some((vr, _)), Some((pr, _))) = (base.member(voter), base.member(&p.proposer)) else {
        return false;
    };
    vr < pr && p.motion.target() != Some(*voter) && electorate(base, p).contains(voter)
}

/// A well-formed proposal on `base` by one of its members (a suspended one
/// only to be reinstated, or against the admin who suspended it).
pub fn check_proposal(base: &Roster, p: &Proposal, now_min: u64) -> Result<(), GroupError> {
    if p.group_id != base.body.group_id || p.base_version != base.body.version {
        return Err(GroupError::Invalid("proposal for another roster"));
    }
    if p.created_at < base.body.at || p.created_at > now_min + FUTURE_SLACK_MIN {
        return Err(GroupError::BadTime);
    }
    let (_, proposer) = base.member(&p.proposer).ok_or(GroupError::NotAllowed)?;
    if let Some(s) = &proposer.suspended {
        let allowed = match &p.motion {
            Motion::Reinstate { member } => *member == p.proposer,
            Motion::Demote { member } | Motion::Remove { member } => *member == s.by,
            _ => false,
        };
        if !allowed {
            return Err(GroupError::NotAllowed);
        }
    }
    apply_motion(&mut base.body.clone(), &p.motion)?;
    if !p.verify() {
        return Err(GroupError::BadSignature);
    }
    Ok(())
}

/// Where a proposal stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub electorate: usize,
    pub yes: usize,
    pub vetoed: bool,
    /// Yes votes it needs (more after a veto).
    pub needed: usize,
    pub passes: bool,
    /// Enough yes votes to freeze the admin it is against.
    pub freezes: bool,
}

/// Counts valid, distinct yes votes from the electorate and valid vetoes.
pub fn tally(base: &Roster, p: &Proposal, ballots: &[Ballot]) -> Tally {
    let hash = p.hash();
    let voters: HashSet<[u8; 32]> = electorate(base, p).into_iter().collect();
    let mut yes = HashSet::new();
    let mut vetoed = false;
    for b in ballots.iter().filter(|b| b.proposal == hash && b.verify()) {
        if b.veto {
            vetoed |= may_veto(base, p, &b.voter);
        } else if voters.contains(&b.voter) {
            yes.insert(b.voter);
        }
    }
    let needed = yes_needed(voters.len(), vetoed);
    Tally {
        electorate: voters.len(),
        yes: yes.len(),
        vetoed,
        needed,
        passes: !voters.is_empty() && yes.len() >= needed,
        freezes: p.motion.against_admin(base).is_some()
            && !voters.is_empty()
            && yes.len() >= freeze_needed(voters.len()),
    }
}

fn name_of(r: &Roster, a: &[u8; 32]) -> String {
    r.member(a).map(|(_, m)| m.name.clone()).unwrap_or_default()
}

/// What a motion did, for people to read.
fn describe(prev: &Roster, motion: &Motion) -> Change {
    match motion {
        Motion::Promote { member } => Change::Promoted {
            name: name_of(prev, member),
        },
        Motion::Demote { member } => Change::Demoted {
            name: name_of(prev, member),
        },
        Motion::Remove { member } => Change::Removed {
            name: name_of(prev, member),
        },
        Motion::Reinstate { member } => Change::Reinstated {
            name: name_of(prev, member),
        },
        Motion::Rename { name } => Change::Renamed { name: name.clone() },
        Motion::Policy { .. } => Change::PolicyChanged,
    }
}

/// The roster a passed proposal makes from `prev` at `at`.
pub fn voted_body(prev: &Roster, p: &Proposal, at: u64) -> Result<RosterBody, GroupError> {
    let mut b = prev.next_body(at);
    let hash = p.hash();
    b.frozen.retain(|f| f.proposal != hash);
    apply_motion(&mut b, &p.motion)?;
    Ok(b)
}

/// The roster a freeze makes from `prev` at `at`: the admin frozen until the
/// proposal is counted, and the members it suspended since the base reinstated.
pub fn frozen_body(prev: &Roster, base: &Roster, p: &Proposal, at: u64) -> Result<RosterBody, GroupError> {
    let admin = p.motion.against_admin(base).ok_or(GroupError::NotAllowed)?;
    let hash = p.hash();
    let mut b = prev.next_body(at);
    if b.frozen.iter().any(|f| f.proposal == hash) {
        return Err(GroupError::Invalid("already frozen"));
    }
    b.frozen.push(Frozen {
        admin,
        until: p.closes(),
        proposal: hash,
    });
    for m in &mut b.members {
        if m.suspended
            .as_ref()
            .is_some_and(|s| s.by == admin && s.at >= base.body.at)
        {
            m.suspended = None;
        }
    }
    Ok(b)
}

fn base_of<'a>(base: Option<&'a Roster>, p: &Proposal) -> Result<&'a Roster, GroupError> {
    base.filter(|b| b.body.version == p.base_version)
        .ok_or(GroupError::Invalid("the proposal's roster is unknown"))
}

/// `next` made by a passed proposal (counted after the deadline and the
/// grace period; five-sixths if a veto is known).
pub fn check_vote(
    prev: &Roster,
    next: &Roster,
    cert: &Certificate,
    base: Option<&Roster>,
    vetoes: &[Ballot],
    now_min: u64,
) -> Result<Vec<Change>, GroupError> {
    let p = &cert.proposal;
    let base = base_of(base, p)?;
    check_proposal(base, p, u64::MAX - FUTURE_SLACK_MIN)?;
    if now_min < p.closes() || next.body.at < p.closes() {
        return Err(GroupError::BadTime);
    }
    let mut ballots: Vec<Ballot> = cert.votes.iter().filter(|b| !b.veto).cloned().collect();
    ballots.extend(vetoes.iter().filter(|b| b.veto).cloned());
    if !tally(base, p, &ballots).passes {
        return Err(GroupError::NotAllowed);
    }
    if voted_body(prev, p, next.body.at)? != next.body {
        return Err(GroupError::Invalid("not what the proposal says"));
    }
    Ok(vec![describe(prev, &p.motion)])
}

/// `next` made by a freeze: a third of the electorate supports demoting or
/// removing an admin, while the vote is still open.
pub fn check_freeze(
    prev: &Roster,
    next: &Roster,
    cert: &Certificate,
    base: Option<&Roster>,
    now_min: u64,
) -> Result<Vec<Change>, GroupError> {
    let p = &cert.proposal;
    let base = base_of(base, p)?;
    check_proposal(base, p, now_min.max(p.created_at))?;
    if next.body.at >= p.closes() {
        return Err(GroupError::BadTime);
    }
    let yes: Vec<Ballot> = cert.votes.iter().filter(|b| !b.veto).cloned().collect();
    if !tally(base, p, &yes).freezes {
        return Err(GroupError::NotAllowed);
    }
    if frozen_body(prev, base, p, next.body.at)? != next.body {
        return Err(GroupError::Invalid("not what the freeze does"));
    }
    let admin = p.motion.against_admin(base).unwrap_or_default();
    Ok(vec![Change::Frozen {
        name: name_of(prev, &admin),
    }])
}

/// The roster that publishes a certificate.
pub fn publish(body: RosterBody, cert: Certificate, freeze: bool) -> Roster {
    Roster {
        body,
        proof: if freeze {
            Proof::Freeze(Box::new(cert))
        } else {
            Proof::Vote(Box::new(cert))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::group::{Member, check_next};

    struct P(AccountKey);

    impl P {
        fn new() -> Self {
            Self(AccountKey::generate())
        }
        fn k(&self) -> [u8; 32] {
            self.0.public()
        }
    }

    fn member(p: &P, name: &str, role: Role, since: u64) -> Member {
        Member {
            account: p.k(),
            name: name.into(),
            role,
            since,
            muted_until: None,
            suspended: None,
        }
    }

    /// Six members, joined at minute 0, roster at minute 10 000; the first is
    /// the only admin.
    fn six() -> (Vec<P>, Roster) {
        let ps: Vec<P> = (0..6).map(|_| P::new()).collect();
        let members = ps
            .iter()
            .enumerate()
            .map(|(i, p)| member(p, &format!("m{i}"), if i == 0 { Role::Admin } else { Role::Member }, 0))
            .collect();
        let r = Roster::sign(
            RosterBody {
                group_id: [7; 16],
                version: 4,
                at: 10_000,
                name: "club".into(),
                members,
                policy: Policy::default(),
                departures: vec![],
                frozen: vec![],
            },
            &ps[0].0,
        );
        (ps, r)
    }

    fn propose(by: &P, base: &Roster, motion: Motion) -> Proposal {
        Proposal::sign(&by.0, base.body.group_id, base.body.version, motion, 10_100)
    }

    fn yes(ps: &[P], idx: &[usize], p: &Proposal) -> Vec<Ballot> {
        idx.iter().map(|i| Ballot::sign(&ps[*i].0, p.hash(), false)).collect()
    }

    #[test]
    fn thresholds() {
        assert_eq!(yes_needed(6, false), 4);
        assert_eq!(yes_needed(6, true), 5);
        assert_eq!(freeze_needed(6), 2);
        assert_eq!(yes_needed(3, false), 2);
        assert_eq!(yes_needed(3, true), 3);
        assert_eq!(yes_needed(2, false), 2);
        assert_eq!(yes_needed(0, false), 1);
        assert_eq!(freeze_needed(1), 1);
    }

    #[test]
    fn who_votes_and_who_vetoes() {
        let (ps, mut base) = six();
        // A newcomer who joined a day before the proposal: no vote yet.
        let late = P::new();
        base.body
            .members
            .push(member(&late, "late", Role::Member, 10_100 - 24 * 60));
        let p = propose(&ps[3], &base, Motion::Rename { name: "new".into() });
        assert_eq!(electorate(&base, &p).len(), 6);
        assert!(may_veto(&base, &p, &ps[0].k()));
        assert!(may_veto(&base, &p, &ps[2].k()));
        assert!(!may_veto(&base, &p, &ps[3].k()), "not oneself");
        assert!(!may_veto(&base, &p, &ps[4].k()), "joined later");
        assert!(!may_veto(&base, &p, &late.k()), "not in the electorate");
        // Nobody vetoes a proposal about themselves.
        let about = propose(&ps[3], &base, Motion::Demote { member: ps[0].k() });
        assert!(!may_veto(&base, &about, &ps[0].k()));
        assert!(may_veto(&base, &about, &ps[1].k()));
        // The first member's proposals cannot be vetoed.
        let top = propose(&ps[0], &base, Motion::Rename { name: "x".into() });
        assert!((0..6).all(|i| !may_veto(&base, &top, &ps[i].k())));
    }

    #[test]
    fn counting_with_and_without_a_veto() {
        let (ps, base) = six();
        let p = propose(&ps[4], &base, Motion::Promote { member: ps[4].k() });
        check_proposal(&base, &p, 10_100).unwrap();
        let mut ballots = yes(&ps, &[1, 2, 3, 4], &p);
        assert!(tally(&base, &p, &ballots).passes, "4 of 6");
        // A duplicate or forged vote does not count.
        ballots.push(ballots[0].clone());
        let mut forged = Ballot::sign(&ps[5].0, p.hash(), false);
        forged.voter = ps[0].k();
        ballots.push(forged);
        assert_eq!(tally(&base, &p, &ballots).yes, 4);
        // An earlier member's veto: now five-sixths.
        ballots.push(Ballot::sign(&ps[1].0, p.hash(), true));
        let t = tally(&base, &p, &ballots);
        assert!(t.vetoed && !t.passes && t.needed == 5);
        ballots.extend(yes(&ps, &[5], &p));
        assert!(tally(&base, &p, &ballots).passes, "5 of 6 overrides the veto");
        // A later member's veto counts for nothing.
        let q = propose(&ps[2], &base, Motion::Rename { name: "z".into() });
        let mut b = yes(&ps, &[1, 2, 3, 4], &q);
        b.push(Ballot::sign(&ps[5].0, q.hash(), true));
        assert!(tally(&base, &q, &b).passes);
    }

    #[test]
    fn suspended_members_appeal() {
        let (ps, mut base) = six();
        base.body.members[3].suspended = Some(crate::group::Suspension {
            by: ps[0].k(),
            at: 9_000,
        });
        let me = |m| propose(&ps[3], &base, m);
        check_proposal(&base, &me(Motion::Reinstate { member: ps[3].k() }), 10_100).unwrap();
        check_proposal(&base, &me(Motion::Demote { member: ps[0].k() }), 10_100).unwrap();
        assert_eq!(
            check_proposal(&base, &me(Motion::Rename { name: "mine".into() }), 10_100),
            Err(GroupError::NotAllowed)
        );
        // And they vote.
        let p = me(Motion::Reinstate { member: ps[3].k() });
        assert!(electorate(&base, &p).contains(&ps[3].k()));
    }

    #[test]
    fn stale_or_bad_proposals() {
        let (ps, base) = six();
        assert!(
            check_proposal(
                &base,
                &propose(&ps[1], &base, Motion::Promote { member: ps[0].k() }),
                10_100
            )
            .is_err()
        );
        assert!(
            check_proposal(
                &base,
                &propose(&ps[1], &base, Motion::Demote { member: ps[2].k() }),
                10_100
            )
            .is_err()
        );
        assert!(
            check_proposal(
                &base,
                &propose(&ps[1], &base, Motion::Rename { name: "club".into() }),
                10_100
            )
            .is_err()
        );
        let mut bad = propose(&ps[1], &base, Motion::Rename { name: "x".into() });
        bad.motion = Motion::Rename { name: "y".into() };
        assert_eq!(check_proposal(&base, &bad, 10_100), Err(GroupError::BadSignature));
        let outsider = P::new();
        assert_eq!(
            check_proposal(
                &base,
                &propose(&outsider, &base, Motion::Rename { name: "x".into() }),
                10_100
            ),
            Err(GroupError::NotAllowed)
        );
        let policy = Policy {
            file_max_mib: 0,
            ..Policy::default()
        };
        assert!(check_proposal(&base, &propose(&ps[1], &base, Motion::Policy { policy }), 10_100).is_err());
    }

    #[test]
    fn a_passed_proposal_becomes_a_roster() {
        let (ps, base) = six();
        let p = propose(&ps[2], &base, Motion::Promote { member: ps[2].k() });
        let cert = Certificate {
            votes: yes(&ps, &[1, 2, 3, 4], &p),
            proposal: p.clone(),
        };
        let at = p.closes();
        let next = publish(voted_body(&base, &p, at).unwrap(), cert.clone(), false);
        assert_eq!(
            check_next(&base, &next, at, Some(&base), &[]).unwrap(),
            vec![Change::Promoted { name: "m2".into() }]
        );
        assert_eq!(next.body.members[2].role, Role::Admin);
        // Not before the deadline and the grace period.
        let early = publish(voted_body(&base, &p, at - 1).unwrap(), cert.clone(), false);
        assert_eq!(
            check_next(&base, &early, at - 1, Some(&base), &[]),
            Err(GroupError::BadTime)
        );
        // Not with one vote too few.
        let short = Certificate {
            votes: yes(&ps, &[1, 2, 3], &p),
            proposal: p.clone(),
        };
        let next2 = publish(voted_body(&base, &p, at).unwrap(), short, false);
        assert_eq!(
            check_next(&base, &next2, at, Some(&base), &[]),
            Err(GroupError::NotAllowed)
        );
        // A known veto raises the bar.
        let veto = Ballot::sign(&ps[0].0, p.hash(), true);
        assert_eq!(
            check_next(&base, &next, at, Some(&base), &[veto]),
            Err(GroupError::NotAllowed)
        );
        // The roster must be exactly what the proposal says.
        let mut extra = voted_body(&base, &p, at).unwrap();
        extra.name = "sneaky".into();
        let sneaky = publish(extra, cert, false);
        assert!(check_next(&base, &sneaky, at, Some(&base), &[]).is_err());
    }

    #[test]
    fn a_third_freezes_an_admin() {
        let (ps, base) = six();
        let p = propose(&ps[3], &base, Motion::Demote { member: ps[0].k() });
        let cert = Certificate {
            votes: yes(&ps, &[3, 4], &p),
            proposal: p.clone(),
        };
        let at = 10_200;
        let frozen = publish(frozen_body(&base, &base, &p, at).unwrap(), cert.clone(), true);
        assert_eq!(
            check_next(&base, &frozen, at, Some(&base), &[]).unwrap(),
            vec![Change::Frozen { name: "m0".into() }]
        );
        assert!(frozen.frozen(&ps[0].k(), at + 1));
        // While frozen, the admin's own rosters are refused.
        let mine = Roster::sign(
            RosterBody {
                name: "mine".into(),
                ..frozen.next_body(at + 5)
            },
            &ps[0].0,
        );
        assert_eq!(
            check_next(&frozen, &mine, at + 5, None, &[]),
            Err(GroupError::NotAllowed)
        );
        // One vote is not a third.
        let weak = Certificate {
            votes: yes(&ps, &[3], &p),
            proposal: p.clone(),
        };
        let no = publish(frozen_body(&base, &base, &p, at).unwrap(), weak, true);
        assert_eq!(
            check_next(&base, &no, at, Some(&base), &[]),
            Err(GroupError::NotAllowed)
        );
        // Only against admins.
        let q = propose(&ps[3], &base, Motion::Remove { member: ps[5].k() });
        assert!(frozen_body(&base, &base, &q, at).is_err());
        // After it closes, the admin signs again.
        let later = p.closes() + 1;
        let again = Roster::sign(
            RosterBody {
                name: "again".into(),
                ..frozen.next_body(later)
            },
            &ps[0].0,
        );
        assert!(check_next(&frozen, &again, later, None, &[]).is_ok());
        assert!(again.body.frozen.is_empty());
    }

    #[test]
    fn a_freeze_undoes_the_admins_suspensions() {
        let (ps, mut base) = six();
        base.body.members[4].suspended = Some(crate::group::Suspension {
            by: ps[0].k(),
            at: 10_050,
        });
        base.body.at = 10_000;
        let p = propose(&ps[3], &base, Motion::Remove { member: ps[0].k() });
        let b = frozen_body(&base, &base, &p, 10_200).unwrap();
        assert!(b.members[4].suspended.is_none());
    }

    #[test]
    fn conflicts() {
        let a = Motion::Demote { member: [1; 32] };
        assert!(a.conflicts(&Motion::Remove { member: [1; 32] }));
        assert!(!a.conflicts(&Motion::Remove { member: [2; 32] }));
        assert!(Motion::Rename { name: "a".into() }.conflicts(&Motion::Rename { name: "b".into() }));
        assert!(!Motion::Rename { name: "a".into() }.conflicts(&Motion::Policy {
            policy: Policy::default()
        }));
    }
}
