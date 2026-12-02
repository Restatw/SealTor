//! Votes at work (docs/GROUPS.md §6): proposing, voting and vetoing, sending
//! ballots to every member, and the counting every client does on its own.
//! A freeze is published as soon as a third of the electorate supports it; a
//! proposal is counted once its deadline and the grace period have passed.
//! Whoever counts first publishes the roster; the others accept it.

use crate::group::{self, Policy, Roster};
use crate::group_ops::{self, clock, decode_roster, devices_to_all, latest_roster, my_key, sign_key};
use crate::payload::Content;
use crate::vote::{self, Ballot, Certificate, Motion, Proposal};
use crate::{Core, CoreError, Event, Inner, Result};
use sealtor_proto::DeviceId;
use sealtor_storage::Store;
use serde::{Deserialize, Serialize};

/// A motion as people read it: names instead of keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionView {
    Promote { name: String },
    Demote { name: String },
    Remove { name: String },
    Reinstate { name: String },
    Rename { name: String },
    Policy { policy: Policy },
}

/// A proposal and where it stands, for the user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalInfo {
    /// The first 8 bytes of its hash, in hex.
    pub id: String,
    pub motion: MotionView,
    pub proposer: String,
    pub created_at_ms: u64,
    /// Votes count until then.
    pub deadline_ms: u64,
    pub electorate: usize,
    pub yes: usize,
    pub needed: usize,
    pub vetoed: bool,
    /// Counted (or dropped) already.
    pub closed: bool,
    /// Our ballot: `Some(false)` yes, `Some(true)` veto.
    pub mine: Option<bool>,
    pub can_vote: bool,
    pub can_veto: bool,
}

/// What a member can propose, by name (see [`Core::group_propose`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MotionRequest {
    Promote { name: String },
    Demote { name: String },
    Remove { name: String },
    Reinstate { name: String },
    Rename { name: String },
    Policy { policy: Policy },
}

fn short(hash: &[u8; 32]) -> String {
    hex::encode(&hash[..8])
}

fn view(r: &Roster, m: &Motion) -> MotionView {
    let name = |a: &[u8; 32]| {
        r.member(a)
            .map(|(_, x)| x.name.clone())
            .unwrap_or_else(|| hex::encode(&a[..4]))
    };
    match m {
        Motion::Promote { member } => MotionView::Promote { name: name(member) },
        Motion::Demote { member } => MotionView::Demote { name: name(member) },
        Motion::Remove { member } => MotionView::Remove { name: name(member) },
        Motion::Reinstate { member } => MotionView::Reinstate { name: name(member) },
        Motion::Rename { name } => MotionView::Rename { name: name.clone() },
        Motion::Policy { policy } => MotionView::Policy { policy: policy.clone() },
    }
}

pub(crate) fn ballots_for(s: &Store, hash: &[u8; 32]) -> Result<Vec<Ballot>> {
    s.ballots(hash)?.iter().map(|b| Ok(postcard::from_bytes(b)?)).collect()
}

struct Open {
    proposal: Proposal,
    closed: bool,
    frozen: bool,
}

fn proposals(s: &Store, gid: &[u8; 16]) -> Result<Vec<Open>> {
    s.proposals(gid)?
        .into_iter()
        .map(|(b, closed, frozen)| {
            Ok(Open {
                proposal: postcard::from_bytes(&b)?,
                closed,
                frozen,
            })
        })
        .collect()
}

fn base_of(s: &Store, p: &Proposal) -> Result<Option<Roster>> {
    s.roster_version(&p.group_id, p.base_version)?
        .map(|b| decode_roster(&b))
        .transpose()
}

fn send(s: &mut Store, inner: &Inner, gid: &[u8; 16], targets: &[DeviceId], c: &Content) -> Result<()> {
    crate::e2ee::queue_control(s, inner, gid, targets, c, crate::now_ms())
}

/// Why a proposal or ballot must be refused, if it must (before any write).
pub(crate) fn refusal(
    s: &Store,
    inner: &Inner,
    content: &Content,
    account_pub: &[u8; 32],
) -> Result<Option<&'static str>> {
    if !matches!(content, Content::GroupProposal(_) | Content::GroupBallot(_)) {
        return Ok(None);
    }
    if !inner.persona {
        return Ok(Some("vote for an account that is not a persona"));
    }
    let Some(g) = s.group()? else {
        return Ok(Some("no group here"));
    };
    let Some(r) = latest_roster(s, &g.group_id)? else {
        return Ok(Some("no roster"));
    };
    if r.member(account_pub).is_none() {
        return Ok(Some("not a member of our group"));
    }
    let now = clock(inner);
    Ok(match content {
        Content::GroupProposal(p) => {
            let Some(base) = base_of(s, p)? else {
                return Ok(Some("proposal on a roster we do not have"));
            };
            let open_one = proposals(s, &g.group_id)?
                .iter()
                .any(|o| !o.closed && o.proposal.proposer == p.proposer && o.proposal.hash() != p.hash());
            if p.proposer != *account_pub {
                Some("proposal forwarded by someone else")
            } else if open_one {
                Some("the proposer has an open proposal already")
            } else if vote::check_proposal(&base, p, now).is_err() {
                Some("invalid proposal")
            } else {
                None
            }
        }
        // Vetoes are forwarded (§6.1); yes votes come from the voter.
        Content::GroupBallot(b) if !b.verify() => Some("invalid vote"),
        Content::GroupBallot(b) if b.voter != *account_pub && !b.veto => Some("vote forwarded by someone else"),
        _ => None,
    })
}

/// Stores an accepted proposal or ballot, then counts.
pub(crate) fn apply(s: &mut Store, inner: &Inner, content: &Content, events: &mut Vec<Event>) -> Result<()> {
    let Some(g) = s.group()? else { return Ok(()) };
    let Some(r) = latest_roster(s, &g.group_id)? else {
        return Ok(());
    };
    match content {
        Content::GroupProposal(p) => {
            if s.put_proposal(&g.group_id, &p.hash(), &postcard::to_stdvec(p)?)? {
                events.push(Event::GroupProposed {
                    proposal: info(s, inner, p, false)?,
                });
            }
        }
        Content::GroupBallot(b) => {
            let new = s.put_ballot(&b.proposal, &b.voter, b.veto, &postcard::to_stdvec(b)?)?;
            if new {
                let voter = r.member(&b.voter).map(|(_, m)| m.name.clone()).unwrap_or_default();
                events.push(Event::GroupBallot {
                    id: short(&b.proposal),
                    voter,
                    veto: b.veto,
                });
            }
        }
        _ => {}
    }
    tick(s, inner, events)
}

/// A roster made by a vote was accepted: its proposal is settled.
pub(crate) fn settled(s: &Store, r: &Roster) -> Result<()> {
    if let group::Proof::Vote(c) = &r.proof {
        s.set_proposal_closed(&c.proposal.hash())?;
    }
    if let group::Proof::Freeze(c) = &r.proof {
        s.set_proposal_frozen(&c.proposal.hash())?;
    }
    Ok(())
}

/// A roster made by a vote was refused because of a veto we know: tell the
/// sender and everyone (docs/GROUPS.md §6.1).
pub(crate) fn spread_vetoes(s: &mut Store, inner: &Inner, r: &Roster) -> Result<()> {
    let group::Proof::Vote(c) = &r.proof else {
        return Ok(());
    };
    let vetoes: Vec<Ballot> = ballots_for(s, &c.proposal.hash())?
        .into_iter()
        .filter(|b| b.veto)
        .collect();
    if vetoes.is_empty() {
        return Ok(());
    }
    let gid = r.body.group_id;
    let Some(current) = latest_roster(s, &gid)? else {
        return Ok(());
    };
    let targets = devices_to_all(s, &current, &my_key(inner))?;
    for v in vetoes {
        send(s, inner, &gid, &targets, &Content::GroupBallot(v))?;
    }
    Ok(())
}

/// Counts every open proposal: publishes a freeze once a third supports one
/// against an admin, and the result once the vote is over.
pub(crate) fn tick(s: &mut Store, inner: &Inner, events: &mut Vec<Event>) -> Result<()> {
    let Some(g) = s.group()? else { return Ok(()) };
    if g.state != 1 {
        return Ok(());
    }
    let now = clock(inner);
    for open in proposals(s, &g.group_id)?.into_iter().filter(|o| !o.closed) {
        let p = &open.proposal;
        let hash = p.hash();
        let Some(base) = base_of(s, p)? else { continue };
        let ballots = ballots_for(s, &hash)?;
        let t = vote::tally(&base, p, &ballots);
        let Some(prev) = latest_roster(s, &g.group_id)? else {
            return Ok(());
        };
        let yes: Vec<Ballot> = ballots.iter().filter(|b| !b.veto).cloned().collect();
        let cert = Certificate {
            proposal: p.clone(),
            votes: yes,
        };
        if now >= p.closes() {
            s.set_proposal_closed(&hash)?;
            let body = if t.passes {
                vote::voted_body(&prev, p, now.max(prev.body.at)).ok()
            } else {
                None
            };
            match body {
                Some(body) => {
                    let next = vote::publish(body, cert, false);
                    match group_ops::publish_any(s, inner, &prev, &next) {
                        Ok(changes) => events.push(Event::GroupUpdated { changes }),
                        Err(e) => events.push(Event::Warning(format!("cannot publish a vote's result: {e}"))),
                    }
                }
                None => events.push(Event::GroupProposalClosed {
                    id: short(&hash),
                    passed: false,
                }),
            }
        } else if t.freezes && !open.frozen && !prev.frozen(&p.motion.against_admin(&base).unwrap_or_default(), now) {
            s.set_proposal_frozen(&hash)?;
            if let Ok(body) = vote::frozen_body(&prev, &base, p, now.max(prev.body.at)) {
                let next = vote::publish(body, cert, true);
                match group_ops::publish_any(s, inner, &prev, &next) {
                    Ok(changes) => events.push(Event::GroupUpdated { changes }),
                    Err(e) => events.push(Event::Warning(format!("cannot publish a freeze: {e}"))),
                }
            }
        }
    }
    Ok(())
}

fn info(s: &Store, inner: &Inner, p: &Proposal, closed: bool) -> Result<ProposalInfo> {
    let hash = p.hash();
    let base = base_of(s, p)?;
    let ballots = ballots_for(s, &hash)?;
    let me = my_key(inner);
    let mine = ballots.iter().find(|b| b.voter == me).map(|b| b.veto);
    let (t, motion, proposer, can_vote, can_veto) = match &base {
        Some(base) => (
            vote::tally(base, p, &ballots),
            view(base, &p.motion),
            base.member(&p.proposer)
                .map(|(_, m)| m.name.clone())
                .unwrap_or_default(),
            vote::electorate(base, p).contains(&me),
            vote::may_veto(base, p, &me),
        ),
        None => return Err(CoreError::NoGroup),
    };
    Ok(ProposalInfo {
        id: short(&hash),
        motion,
        proposer,
        created_at_ms: p.created_at * 60_000,
        deadline_ms: p.deadline() * 60_000,
        electorate: t.electorate,
        yes: t.yes,
        needed: t.needed,
        vetoed: t.vetoed,
        closed,
        mine,
        can_vote: can_vote && !closed && clock(inner) < p.deadline(),
        can_veto: can_veto && !closed && clock(inner) < p.deadline(),
    })
}

impl Core {
    /// Proposes a change to the group (docs/GROUPS.md §6). We vote yes on it.
    pub async fn group_propose(&self, request: MotionRequest) -> Result<ProposalInfo> {
        if !self.inner.persona {
            return Err(CoreError::GroupNeedsPersona);
        }
        let inner = self.inner.clone();
        let info = self
            .inner
            .db_core(move |s| {
                let (g, r) = group_ops::joined_group(s)?;
                let key = sign_key(s)?;
                let me = key.public();
                let account = |name: &str| -> Result<[u8; 32]> {
                    r.member_by_name(name)
                        .map(|(_, m)| m.account)
                        .ok_or_else(|| CoreError::UnknownMember(name.to_owned()))
                };
                let motion = match request {
                    MotionRequest::Promote { name } => Motion::Promote {
                        member: account(&name)?,
                    },
                    MotionRequest::Demote { name } => Motion::Demote {
                        member: account(&name)?,
                    },
                    MotionRequest::Remove { name } => Motion::Remove {
                        member: account(&name)?,
                    },
                    MotionRequest::Reinstate { name } => Motion::Reinstate {
                        member: account(&name)?,
                    },
                    MotionRequest::Rename { name } => Motion::Rename { name },
                    MotionRequest::Policy { policy } => Motion::Policy { policy },
                };
                if proposals(s, &g.group_id)?
                    .iter()
                    .any(|o| !o.closed && o.proposal.proposer == me)
                {
                    return Err(CoreError::ProposalOpen);
                }
                let now = clock(&inner);
                let p = Proposal::sign(&key, g.group_id, r.body.version, motion, now.max(r.body.at));
                vote::check_proposal(&r, &p, now)?;
                let yes = Ballot::sign(&key, p.hash(), false);
                s.atomic(|s| {
                    s.put_proposal(&g.group_id, &p.hash(), &postcard::to_stdvec(&p)?)?;
                    s.put_ballot(&p.hash(), &me, false, &postcard::to_stdvec(&yes)?)?;
                    let targets = devices_to_all(s, &r, &me)?;
                    send(s, &inner, &g.group_id, &targets, &Content::GroupProposal(p.clone()))?;
                    send(s, &inner, &g.group_id, &targets, &Content::GroupBallot(yes.clone()))?;
                    info(s, &inner, &p, false)
                })
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(info)
    }

    /// Votes yes on a proposal, or vetoes it (`veto`). `id` is a prefix of
    /// its id.
    pub async fn group_vote(&self, id: &str, veto: bool) -> Result<ProposalInfo> {
        if !self.inner.persona {
            return Err(CoreError::GroupNeedsPersona);
        }
        let inner = self.inner.clone();
        let id = id.to_lowercase();
        let info = self
            .inner
            .db_core(move |s| {
                let (g, r) = group_ops::joined_group(s)?;
                let key = sign_key(s)?;
                let me = key.public();
                let all = proposals(s, &g.group_id)?;
                let found: Vec<&Open> = all
                    .iter()
                    .filter(|o| short(&o.proposal.hash()).starts_with(&id))
                    .collect();
                let [open] = found[..] else {
                    return Err(CoreError::UnknownProposal(id));
                };
                let p = &open.proposal;
                let base = base_of(s, p)?.ok_or(CoreError::NoGroup)?;
                if open.closed || clock(&inner) >= p.deadline() {
                    return Err(CoreError::VoteClosed);
                }
                if veto {
                    if !vote::may_veto(&base, p, &me) {
                        return Err(CoreError::CannotVeto);
                    }
                } else {
                    if !vote::electorate(&base, p).contains(&me) {
                        return Err(CoreError::CannotVote);
                    }
                    // Never yes on two open proposals that conflict (§6.1).
                    for other in all.iter().filter(|o| !o.closed && o.proposal.hash() != p.hash()) {
                        let voted = ballots_for(s, &other.proposal.hash())?
                            .iter()
                            .any(|b| b.voter == me && !b.veto);
                        if voted && other.proposal.motion.conflicts(&p.motion) {
                            return Err(CoreError::ConflictingVote(short(&other.proposal.hash())));
                        }
                    }
                }
                let ballot = Ballot::sign(&key, p.hash(), veto);
                let mut events = Vec::new();
                let out = s.atomic(|s| {
                    s.put_ballot(&p.hash(), &me, veto, &postcard::to_stdvec(&ballot)?)?;
                    let targets = devices_to_all(s, &r, &me)?;
                    send(s, &inner, &g.group_id, &targets, &Content::GroupBallot(ballot.clone()))?;
                    tick(s, &inner, &mut events)?;
                    info(s, &inner, p, false)
                })?;
                for e in events {
                    inner.emit(e);
                }
                Ok(out)
            })
            .await?;
        self.inner.outbox_wake.notify_one();
        Ok(info)
    }

    /// The group's proposals, newest first.
    pub async fn group_proposals(&self) -> Result<Vec<ProposalInfo>> {
        if !self.inner.persona {
            return Err(CoreError::GroupNeedsPersona);
        }
        let inner = self.inner.clone();
        self.inner
            .db_core(move |s| {
                let Some(g) = s.group()? else { return Ok(Vec::new()) };
                let mut out = Vec::new();
                for o in proposals(s, &g.group_id)?.iter().rev() {
                    if let Ok(i) = info(s, &inner, &o.proposal, o.closed) {
                        out.push(i);
                    }
                }
                Ok(out)
            })
            .await
    }

    /// Counts the open proposals now (the mailbox loop does it too).
    pub async fn group_count_votes(&self) -> Result<()> {
        let inner = self.inner.clone();
        let events = self
            .inner
            .db_core(move |s| {
                let mut events = Vec::new();
                s.atomic(|s| tick(s, &inner, &mut events))?;
                Ok(events)
            })
            .await?;
        for e in events {
            self.inner.emit(e);
        }
        self.inner.outbox_wake.notify_one();
        Ok(())
    }

    /// **Tests only.** Moves this account's group clock `minutes` ahead (to
    /// reach a vote's deadline without waiting a week).
    #[doc(hidden)]
    pub fn test_advance_group_clock(&self, minutes: u64) {
        self.inner
            .group_clock_skew
            .fetch_add(minutes, std::sync::atomic::Ordering::Relaxed);
    }
}
