//! Groups (docs/GROUPS.md): personas, invites, the roster, sending to
//! everyone, admin actions and leaving, over a relay with the TCP transport.

mod common;
use common::*;
use sealtor_core::{
    Core, CoreConfig, CoreError, Event, GroupAction, GroupState, GroupTransport as Transport, Mode, group::Change,
};
use sealtor_transport::TcpTransport;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

struct Person {
    _main: Core,
    p: Core,
    rx: UnboundedReceiver<Event>,
    events: Vec<Event>,
}

async fn person(dir: &Path, relay: &str) -> Person {
    person_on(dir, Some(relay)).await
}

/// A person whose persona has a mailbox on `relay`, or none at all.
async fn person_on(dir: &Path, relay: Option<&str>) -> Person {
    let (main, _) = make(dir, "laptop", Mode::Full);
    let open = main.create_persona("group").await.unwrap();
    let (p, rx) = Core::open(CoreConfig {
        data_dir: open.data_dir,
        secret: open.secret,
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    })
    .unwrap();
    p.test_without_send_delays().await.unwrap();
    if let Some(relay) = relay {
        p.add_relay(relay).await.unwrap();
    }
    p.start().await.unwrap();
    Person {
        _main: main,
        p,
        rx,
        events: Vec::new(),
    }
}

/// One round of fetching for everyone, then a short pause.
async fn round(people: &mut [&mut Person]) {
    until("a round", people, |_| true).await;
    tokio::time::sleep(Duration::from_millis(250)).await;
}

/// Fetches everyone's mail until `cond` holds (personas fetch only every
/// 1–3 minutes by themselves).
async fn until(what: &str, people: &mut [&mut Person], cond: impl Fn(&[&mut Person]) -> bool) {
    for _ in 0..120 {
        for x in people.iter_mut() {
            let _ = x.p.fetch_once(Duration::from_secs(5)).await;
            while let Ok(e) = x.rx.try_recv() {
                x.events.push(e);
            }
        }
        if cond(people) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    panic!("timed out waiting until {what}");
}

fn got(x: &Person, f: impl Fn(&Event) -> bool) -> bool {
    x.events.iter().any(f)
}

fn said(x: &Person, from: &str, body: &str) -> bool {
    got(
        x,
        |e| matches!(e, Event::GroupMessage { from: f, body: b, .. } if f == from && b == body),
    )
}

async fn knows(x: &Person, name: &str) -> bool {
    x.p.contacts().await.unwrap().iter().any(|c| c.name == name)
}

async fn names(x: &Person) -> Vec<String> {
    x.p.group_info()
        .await
        .unwrap()
        .unwrap()
        .members
        .into_iter()
        .map(|m| m.name)
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn invite_join_and_talk() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    let mut cat = person(dirs[2].path(), &relay).await;

    // Only personas have groups.
    let (plain, _) = make(dirs[3].path(), "plain", Mode::Full);
    assert!(matches!(
        plain.create_group("x", "y", Transport::Relay).await,
        Err(CoreError::GroupNeedsPersona)
    ));

    let info = ann.p.create_group("book club", "ann", Transport::Relay).await.unwrap();
    assert_eq!(info.version, 1);
    assert!(info.members[0].admin && info.members[0].me);
    assert!(matches!(
        ann.p.create_group("again", "ann", Transport::Relay).await,
        Err(CoreError::GroupExists)
    ));
    let code = ann.p.group_invite(5, false).await.unwrap();
    assert!(code.starts_with("sealtor-group1:"));
    // The invite shows the transport and suggests the admin persona's relays.
    let gi = sealtor_core::group::GroupInvite::decode(&code, u64::MAX / 2 - 1).err();
    assert!(gi.is_some(), "expired far in the future");
    let gi = sealtor_core::group::GroupInvite::decode(&code, 0).unwrap();
    assert_eq!(gi.transport, Transport::Relay);
    assert_eq!(gi.relays.len(), 1);
    assert_eq!(
        (gi.relays[0].address.as_str(), gi.relays[0].code),
        (relay.as_str(), None)
    );
    assert!(
        gi.invite.routes.address.is_none(),
        "no onion address in a relay-only group"
    );
    // Members cannot invite.
    assert_eq!(bob.p.join_group(&code, "bob").await.unwrap(), "book club");
    assert_eq!(bob.p.group_info().await.unwrap().unwrap().state, GroupState::Joining);
    assert!(matches!(
        bob.p.group_send("too early").await,
        Err(CoreError::GroupJoining)
    ));
    until("bob is let in", &mut [&mut ann, &mut bob], |p| {
        got(
            p[1],
            |e| matches!(e, Event::GroupJoined { group } if group == "book club"),
        )
    })
    .await;
    assert!(matches!(
        bob.p.group_invite(1, false).await,
        Err(CoreError::NotGroupAdmin)
    ));

    // A second newcomer: the members exchange devices and say hello.
    cat.p.join_group(&code, "cat").await.unwrap();
    until("cat is in and knows bob", &mut [&mut ann, &mut bob, &mut cat], |p| {
        got(p[2], |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    for _ in 0..120 {
        if knows(&bob, "cat").await && knows(&cat, "bob").await {
            break;
        }
        round(&mut [&mut ann, &mut bob, &mut cat]).await;
    }
    assert!(
        knows(&bob, "cat").await && knows(&cat, "bob").await,
        "members became contacts"
    );
    assert_eq!(names(&ann).await, ["ann", "bob", "cat"]);
    assert_eq!(names(&cat).await, ["ann", "bob", "cat"]);

    // One message, everyone gets it, named as in the roster.
    cat.p.group_send("hello everyone").await.unwrap();
    bob.p.group_send("hi cat").await.unwrap();
    until("everyone reads everyone", &mut [&mut ann, &mut bob, &mut cat], |p| {
        said(p[0], "cat", "hello everyone")
            && said(p[1], "cat", "hello everyone")
            && said(p[0], "bob", "hi cat")
            && said(p[2], "bob", "hi cat")
    })
    .await;
    let hist = ann.p.group_history(10).await.unwrap();
    assert_eq!(hist.len(), 2);
    assert!(hist.iter().all(|(_, from)| from.is_some()));
    let mine = cat.p.group_history(10).await.unwrap();
    assert!(
        mine.iter()
            .any(|(m, from)| from.is_none() && m.body == b"hello everyone")
    );
    // Nothing reached anyone's main account.
    assert!(ann._main.contacts().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn admins_mute_suspend_approve_and_members_leave() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    let mut cat = person(dirs[2].path(), &relay).await;
    let mut dan = person(dirs[3].path(), &relay).await;
    ann.p.create_group("club", "ann", Transport::Relay).await.unwrap();
    let open = ann.p.group_invite(2, false).await.unwrap();
    bob.p.join_group(&open, "bob").await.unwrap();
    cat.p.join_group(&open, "cat").await.unwrap();
    until("bob and cat are in", &mut [&mut ann, &mut bob, &mut cat], |p| {
        got(p[1], |e| matches!(e, Event::GroupJoined { .. })) && got(p[2], |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    // The invite was for two.
    assert!(dan.p.join_group(&open, "dan").await.is_ok());
    for _ in 0..8 {
        round(&mut [&mut ann, &mut dan]).await;
    }
    assert_eq!(names(&ann).await, ["ann", "bob", "cat"]);

    // Muted: bob cannot post; the others see it.
    ann.p
        .group_admin(GroupAction::Mute {
            name: "bob".into(),
            minutes: 60,
        })
        .await
        .unwrap();
    until("bob learns he is muted", &mut [&mut ann, &mut bob], |p| {
        got(
            p[1],
            |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Muted { .. }])),
        )
    })
    .await;
    assert!(matches!(bob.p.group_send("can I?").await, Err(CoreError::GroupMuted)));
    // Members cannot act as admins.
    assert!(matches!(
        bob.p.group_admin(GroupAction::Suspend { name: "cat".into() }).await,
        Err(CoreError::NotGroupAdmin)
    ));

    // Suspended: cat gets nothing more and is refused.
    ann.p
        .group_admin(GroupAction::Suspend { name: "cat".into() })
        .await
        .unwrap();
    until(
        "cat is suspended everywhere",
        &mut [&mut ann, &mut bob, &mut cat],
        |p| {
            got(
                p[2],
                |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Suspended { .. }])),
            )
        },
    )
    .await;
    assert!(matches!(
        cat.p.group_send("still here").await,
        Err(CoreError::GroupSuspended)
    ));
    ann.p.group_send("after the suspension").await.unwrap();
    until("bob reads it", &mut [&mut ann, &mut bob, &mut cat], |p| {
        said(p[1], "ann", "after the suspension")
    })
    .await;
    assert!(!said(&cat, "ann", "after the suspension"));

    // Bob leaves: the admin drops him from the roster with his signature.
    bob.p.group_leave().await.unwrap();
    assert_eq!(bob.p.group_info().await.unwrap().unwrap().state, GroupState::Left);
    until("ann drops bob", &mut [&mut ann, &mut bob], |_| true).await;
    for _ in 0..120 {
        if names(&ann).await == ["ann", "cat"] {
            break;
        }
        round(&mut [&mut ann, &mut bob]).await;
    }
    assert_eq!(names(&ann).await, ["ann", "cat"], "{:#?}", ann.events);

    // A manual invite: ann has to approve.
    let manual = ann.p.group_invite(1, true).await.unwrap();
    let mut eve = person(tempfile::tempdir().unwrap().keep().as_path(), &relay).await;
    eve.p.join_group(&manual, "eve").await.unwrap();
    until("ann sees eve's request", &mut [&mut ann, &mut eve], |p| {
        got(p[0], |e| matches!(e, Event::GroupJoinRequest { name } if name == "eve"))
    })
    .await;
    assert_eq!(ann.p.group_info().await.unwrap().unwrap().requests, ["eve"]);
    ann.p
        .group_admin(GroupAction::Approve { name: "eve".into() })
        .await
        .unwrap();
    until("eve is in", &mut [&mut ann, &mut eve], |p| {
        got(p[1], |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    assert_eq!(names(&eve).await, ["ann", "cat", "eve"]);
}

/// Mixed: members online at the same time talk directly; a member who keeps
/// its onion off is written to through its relay.
#[tokio::test(flavor = "multi_thread")]
async fn mixed_groups_talk_directly_when_they_can() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    ann.p.create_group("club", "ann", Transport::Mixed).await.unwrap();
    let code = ann.p.group_invite(1, false).await.unwrap();
    let gi = sealtor_core::group::GroupInvite::decode(&code, 0).unwrap();
    assert_eq!(gi.transport, Transport::Mixed);
    assert!(
        gi.invite.routes.address.is_some(),
        "the admin's onion address comes along"
    );
    bob.p.join_group(&code, "bob").await.unwrap();
    until("bob is in", &mut [&mut ann, &mut bob], |p| {
        got(p[1], |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    assert!(bob.p.group_info().await.unwrap().unwrap().direct);

    // Both online with their onions: the copy goes directly.
    let id = bob.p.group_send("straight to you").await.unwrap();
    until("ann reads it", &mut [&mut ann, &mut bob], |p| {
        said(p[0], "bob", "straight to you")
    })
    .await;
    assert!(got(
        &bob,
        |e| matches!(e, Event::MessageDelivered { message_id, .. } if *message_id == id)
    ));

    // Bob switches his onion off: ann writes to him through his relay.
    bob.p.group_set_direct(false).await.unwrap();
    assert!(!bob.p.group_info().await.unwrap().unwrap().direct);
    for _ in 0..20 {
        round(&mut [&mut ann, &mut bob]).await;
        let known = ann.p.contacts().await.unwrap();
        if known
            .iter()
            .any(|c| c.name == "bob" && c.devices.iter().all(|d| d.address.is_none()))
        {
            break;
        }
    }
    let id = ann.p.group_send("via your relay").await.unwrap();
    until("bob reads it", &mut [&mut ann, &mut bob], |p| {
        said(p[1], "ann", "via your relay")
    })
    .await;
    assert!(got(
        &ann,
        |e| matches!(e, Event::MessageRelayed { message_id, .. } if *message_id == id)
    ));
}

/// Tor only: no relay anywhere; members online at the same time still talk.
#[tokio::test(flavor = "multi_thread")]
async fn tor_only_groups_need_no_relay() {
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person_on(dirs[0].path(), None).await;
    let mut bob = person_on(dirs[1].path(), None).await;
    ann.p.create_group("no relays", "ann", Transport::Tor).await.unwrap();
    assert!(ann.p.relays().is_empty());
    let code = ann.p.group_invite(1, false).await.unwrap();
    bob.p.join_group(&code, "bob").await.unwrap();
    until("bob is in", &mut [&mut ann, &mut bob], |p| {
        got(p[1], |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    // The onion service cannot be switched off here.
    assert!(matches!(
        bob.p.group_set_direct(false).await,
        Err(CoreError::GroupNeedsDirect)
    ));
    bob.p.group_send("no relay needed").await.unwrap();
    ann.p.group_send("indeed").await.unwrap();
    until("both read", &mut [&mut ann, &mut bob], |p| {
        said(p[0], "bob", "no relay needed") && said(p[1], "ann", "indeed")
    })
    .await;
}

fn skip(people: &[&Person], minutes: u64) {
    for x in people {
        x.p.test_advance_group_clock(minutes);
    }
}

/// Votes (docs/GROUPS.md §6): a proposal that passes, one an earlier member
/// vetoes, and a freeze that stops an admin. Clocks are moved forward
/// instead of waiting days.
#[tokio::test(flavor = "multi_thread")]
async fn votes_vetoes_and_freezes() {
    use sealtor_core::MotionRequest;
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    let mut cat = person(dirs[2].path(), &relay).await;
    let mut dan = person(dirs[3].path(), &relay).await;
    ann.p.create_group("club", "ann", Transport::Relay).await.unwrap();
    let code = ann.p.group_invite(3, false).await.unwrap();
    for (x, name) in [(&bob, "bob"), (&cat, "cat"), (&dan, "dan")] {
        x.p.join_group(&code, name).await.unwrap();
    }
    until("everyone is in", &mut [&mut ann, &mut bob, &mut cat, &mut dan], |p| {
        p[1..]
            .iter()
            .all(|x| got(x, |e| matches!(e, Event::GroupJoined { .. })))
    })
    .await;
    for _ in 0..40 {
        if knows(&dan, "bob").await && knows(&dan, "cat").await && knows(&bob, "cat").await {
            break;
        }
        round(&mut [&mut ann, &mut bob, &mut cat, &mut dan]).await;
    }
    // Members vote only 72 hours after joining.
    assert!(matches!(
        dan.p.group_propose(MotionRequest::Rename { name: "too soon".into() }).await,
        Ok(p) if p.electorate == 0
    ));
    // That first proposal has nobody to pass it; let it close.
    skip(&[&ann, &bob, &cat, &dan], 8 * 24 * 60 + 10);
    for x in [&ann, &bob, &cat, &dan] {
        x.p.group_count_votes().await.unwrap();
    }
    round(&mut [&mut ann, &mut bob, &mut cat, &mut dan]).await;

    // 1. Passes with three of four: the group is renamed everywhere.
    let p = dan
        .p
        .group_propose(MotionRequest::Rename {
            name: "book club".into(),
        })
        .await
        .unwrap();
    assert_eq!((p.electorate, p.needed, p.yes), (4, 3, 1));
    until(
        "everyone has the proposal",
        &mut [&mut ann, &mut bob, &mut cat, &mut dan],
        |x| {
            x[1..3].iter().all(|y| {
                got(
                    y,
                    |e| matches!(e, Event::GroupProposed { proposal } if proposal.id == p.id),
                )
            })
        },
    )
    .await;
    bob.p.group_vote(&p.id, false).await.unwrap();
    cat.p.group_vote(&p.id, false).await.unwrap();
    // A member who joined after dan cannot veto; ann could but does not.
    assert!(matches!(
        dan.p.group_vote(&p.id, true).await,
        Err(CoreError::CannotVeto)
    ));
    until(
        "the votes are everywhere",
        &mut [&mut ann, &mut bob, &mut cat, &mut dan],
        |x| {
            [0, 1, 3].iter().all(|i| {
                got(
                    x[*i],
                    |e| matches!(e, Event::GroupBallot { voter, .. } if voter == "cat"),
                )
            })
        },
    )
    .await;
    skip(&[&ann, &bob, &cat, &dan], 8 * 24 * 60 + 10);
    for x in [&ann, &bob, &cat, &dan] {
        x.p.group_count_votes().await.unwrap();
    }
    for _ in 0..40 {
        let mut all = true;
        for x in [&ann, &bob, &cat, &dan] {
            all &= x.p.group_info().await.unwrap().unwrap().name == "book club";
        }
        if all {
            break;
        }
        round(&mut [&mut ann, &mut bob, &mut cat, &mut dan]).await;
    }
    for x in [&ann, &bob, &cat, &dan] {
        assert_eq!(x.p.group_info().await.unwrap().unwrap().name, "book club");
    }

    // 2. An earlier member's veto: three of four is no longer enough.
    let p = dan
        .p
        .group_propose(MotionRequest::Promote { name: "dan".into() })
        .await
        .unwrap();
    until("everyone has it", &mut [&mut ann, &mut bob, &mut cat, &mut dan], |x| {
        x[..3].iter().all(|y| {
            got(
                y,
                |e| matches!(e, Event::GroupProposed { proposal } if proposal.id == p.id),
            )
        })
    })
    .await;
    ann.p.group_vote(&p.id, true).await.unwrap();
    bob.p.group_vote(&p.id, false).await.unwrap();
    cat.p.group_vote(&p.id, false).await.unwrap();
    for _ in 0..10 {
        round(&mut [&mut ann, &mut bob, &mut cat, &mut dan]).await;
    }
    let seen = dan.p.group_proposals().await.unwrap();
    let mine = seen.iter().find(|x| x.id == p.id).unwrap();
    assert!(mine.vetoed && mine.yes == 3 && mine.needed == 4);
    skip(&[&ann, &bob, &cat, &dan], 8 * 24 * 60 + 10);
    for x in [&ann, &bob, &cat, &dan] {
        x.p.group_count_votes().await.unwrap();
    }
    for _ in 0..6 {
        round(&mut [&mut ann, &mut bob, &mut cat, &mut dan]).await;
    }
    let info = dan.p.group_info().await.unwrap().unwrap();
    assert!(!info.members.iter().find(|m| m.name == "dan").unwrap().admin, "vetoed");

    // 3. A third against the admin freezes her at once.
    let p = bob
        .p
        .group_propose(MotionRequest::Demote { name: "ann".into() })
        .await
        .unwrap();
    until("cat has it", &mut [&mut bob, &mut cat], |x| {
        got(
            x[1],
            |e| matches!(e, Event::GroupProposed { proposal } if proposal.id == p.id),
        )
    })
    .await;
    // Ann cannot veto a proposal about herself.
    until("ann has it", &mut [&mut ann, &mut bob], |x| {
        got(
            x[0],
            |e| matches!(e, Event::GroupProposed { proposal } if proposal.id == p.id),
        )
    })
    .await;
    assert!(matches!(
        ann.p.group_vote(&p.id, true).await,
        Err(CoreError::CannotVeto)
    ));
    cat.p.group_vote(&p.id, false).await.unwrap();
    until("ann is frozen", &mut [&mut ann, &mut bob, &mut cat, &mut dan], |x| {
        got(
            x[0],
            |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Frozen { .. }])),
        )
    })
    .await;
    assert!(
        ann.p
            .group_admin(GroupAction::Mute {
                name: "dan".into(),
                minutes: 10
            })
            .await
            .is_err(),
        "a frozen admin signs nothing"
    );
}

/// A suspended member keeps its vote and appeals (docs/GROUPS.md §7.2).
#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_member_appeals() {
    use sealtor_core::MotionRequest;
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    let mut cat = person(dirs[2].path(), &relay).await;
    ann.p.create_group("club", "ann", Transport::Relay).await.unwrap();
    let code = ann.p.group_invite(2, false).await.unwrap();
    bob.p.join_group(&code, "bob").await.unwrap();
    cat.p.join_group(&code, "cat").await.unwrap();
    until("both are in", &mut [&mut ann, &mut bob, &mut cat], |p| {
        p[1..]
            .iter()
            .all(|x| got(x, |e| matches!(e, Event::GroupJoined { .. })))
    })
    .await;
    for _ in 0..40 {
        if knows(&bob, "cat").await && knows(&cat, "bob").await {
            break;
        }
        round(&mut [&mut ann, &mut bob, &mut cat]).await;
    }
    skip(&[&ann, &bob, &cat], 73 * 60);
    ann.p
        .group_admin(GroupAction::Suspend { name: "cat".into() })
        .await
        .unwrap();
    until("cat is suspended", &mut [&mut ann, &mut bob, &mut cat], |p| {
        got(
            p[2],
            |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Suspended { .. }])),
        )
    })
    .await;
    // Cat may propose only her own reinstatement (or against ann).
    assert!(
        cat.p
            .group_propose(MotionRequest::Rename { name: "mine".into() })
            .await
            .is_err()
    );
    let p = cat
        .p
        .group_propose(MotionRequest::Reinstate { name: "cat".into() })
        .await
        .unwrap();
    assert_eq!((p.electorate, p.needed), (3, 2));
    until("bob has it", &mut [&mut ann, &mut bob, &mut cat], |x| {
        got(
            x[1],
            |e| matches!(e, Event::GroupProposed { proposal } if proposal.id == p.id),
        )
    })
    .await;
    bob.p.group_vote(&p.id, false).await.unwrap();
    for _ in 0..6 {
        round(&mut [&mut ann, &mut bob, &mut cat]).await;
    }
    skip(&[&ann, &bob, &cat], 8 * 24 * 60 + 10);
    for x in [&ann, &bob, &cat] {
        x.p.group_count_votes().await.unwrap();
    }
    until("cat is back", &mut [&mut ann, &mut bob, &mut cat], |p| {
        got(
            p[2],
            |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Reinstated { .. }])),
        )
    })
    .await;
    cat.p.group_send("thanks").await.unwrap();
    until("ann reads cat again", &mut [&mut ann, &mut bob, &mut cat], |p| {
        said(p[0], "cat", "thanks")
    })
    .await;
}

/// Blocking a member drops its messages here, unseen by it; the group goes on.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_member_is_not_heard() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    let mut cat = person(dirs[2].path(), &relay).await;
    ann.p.create_group("club", "ann", Transport::Relay).await.unwrap();
    let code = ann.p.group_invite(2, false).await.unwrap();
    bob.p.join_group(&code, "bob").await.unwrap();
    cat.p.join_group(&code, "cat").await.unwrap();
    until("both are in", &mut [&mut ann, &mut bob, &mut cat], |p| {
        p[1..]
            .iter()
            .all(|x| got(x, |e| matches!(e, Event::GroupJoined { .. })))
    })
    .await;
    for _ in 0..40 {
        if knows(&bob, "cat").await && knows(&cat, "bob").await {
            break;
        }
        round(&mut [&mut ann, &mut bob, &mut cat]).await;
    }
    assert_eq!(cat.p.set_blocked("bob", true).await.unwrap(), "bob");
    bob.p.group_send("can you hear me").await.unwrap();
    bob.p.send("cat", "in private").await.unwrap();
    until("ann hears bob", &mut [&mut ann, &mut bob, &mut cat], |p| {
        said(p[0], "bob", "can you hear me")
    })
    .await;
    for _ in 0..6 {
        round(&mut [&mut ann, &mut bob, &mut cat]).await;
    }
    assert!(!said(&cat, "bob", "can you hear me"));
    assert!(!got(&cat, |e| matches!(e, Event::MessageReceived { .. })));
    assert!(cat.p.group_history(10).await.unwrap().is_empty());
    // Unblocked: heard again.
    cat.p.set_blocked("bob", false).await.unwrap();
    bob.p.group_send("now?").await.unwrap();
    until("cat hears bob", &mut [&mut ann, &mut bob, &mut cat], |p| {
        said(p[2], "bob", "now?")
    })
    .await;
}

/// Files in a group: to every member, within the group's limit.
#[tokio::test(flavor = "multi_thread")]
async fn files_go_to_every_member() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    let mut cat = person(dirs[2].path(), &relay).await;
    ann.p.create_group("club", "ann", Transport::Relay).await.unwrap();
    let code = ann.p.group_invite(2, false).await.unwrap();
    bob.p.join_group(&code, "bob").await.unwrap();
    cat.p.join_group(&code, "cat").await.unwrap();
    until("both are in", &mut [&mut ann, &mut bob, &mut cat], |p| {
        p[1..]
            .iter()
            .all(|x| got(x, |e| matches!(e, Event::GroupJoined { .. })))
    })
    .await;
    for _ in 0..40 {
        if knows(&bob, "cat").await && knows(&cat, "bob").await {
            break;
        }
        round(&mut [&mut ann, &mut bob, &mut cat]).await;
    }
    // Over the group's limit (2 MiB by default).
    assert!(matches!(
        bob.p.group_send_file("big.bin", vec![0; 2 * 1024 * 1024 + 1]).await,
        Err(CoreError::GroupFileTooLarge(2))
    ));
    let data: Vec<u8> = (0..120_000u32).map(|i| (i * 31) as u8).collect();
    let sent = bob.p.group_send_file("notes.txt", data.clone()).await.unwrap();
    until("ann and cat have it whole", &mut [&mut ann, &mut bob, &mut cat], |p| {
        [0, 2].iter().all(|i| {
            got(
                p[*i],
                |e| matches!(e, Event::GroupFileReceived { from, name, .. } if from == "bob" && name == "notes.txt"),
            ) && got(p[*i], |e| matches!(e, Event::FileComplete { ok: true, .. }))
        })
    })
    .await;
    for x in [&ann, &cat] {
        let files = x.p.group_files().await.unwrap();
        assert_eq!(files.len(), 1);
        let (name, got) = x.p.file_data(files[0].message_id).await.unwrap();
        assert_eq!((name.as_str(), got), ("notes.txt", data.clone()));
    }
    assert_eq!(bob.p.group_files().await.unwrap()[0].message_id, sent.message_id);
}

/// A new group with the same members: its invite goes to them through the
/// old group, no admin involved (docs/GROUPS.md §7.3).
#[tokio::test(flavor = "multi_thread")]
async fn a_new_group_with_the_same_members() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let mut ann = person(dirs[0].path(), &relay).await;
    let mut bob = person(dirs[1].path(), &relay).await;
    ann.p.create_group("old", "ann", Transport::Relay).await.unwrap();
    let code = ann.p.group_invite(1, false).await.unwrap();
    bob.p.join_group(&code, "bob").await.unwrap();
    until("bob is in", &mut [&mut ann, &mut bob], |p| {
        got(p[1], |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    // Bob, a plain member, starts the new group with another persona.
    let mut bob2 = person(dirs[2].path(), &relay).await;
    bob2.p.create_group("new", "bob", Transport::Relay).await.unwrap();
    let new_code = bob2.p.group_invite(1, false).await.unwrap();
    assert!(bob.p.group_offer(&new_code, vec!["nobody".into()]).await.is_err());
    assert_eq!(bob.p.group_offer(&new_code, vec![]).await.unwrap(), 1);
    until("ann gets the offer", &mut [&mut ann, &mut bob], |p| {
        got(
            p[0],
            |e| matches!(e, Event::GroupOffer { from, group, .. } if from == "bob" && group == "new"),
        )
    })
    .await;
    let offered = ann
        .events
        .iter()
        .find_map(|e| match e {
            Event::GroupOffer { code, .. } => Some(code.clone()),
            _ => None,
        })
        .unwrap();
    let mut ann2 = person(dirs[3].path(), &relay).await;
    ann2.p.join_group(&offered, "ann").await.unwrap();
    until("ann is in the new group", &mut [&mut ann2, &mut bob2], |p| {
        got(p[0], |e| matches!(e, Event::GroupJoined { group } if group == "new"))
    })
    .await;
}
