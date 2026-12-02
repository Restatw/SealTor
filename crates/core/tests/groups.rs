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
    assert!(code.starts_with("sealtor-group2:"));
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
async fn admins_mute_remove_approve_and_members_leave() {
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
        bob.p.group_admin(GroupAction::Remove { name: "cat".into() }).await,
        Err(CoreError::NotGroupAdmin)
    ));

    // Removed: cat learns it, gets nothing more and cannot write.
    ann.p
        .group_admin(GroupAction::Remove { name: "cat".into() })
        .await
        .unwrap();
    until("cat is removed everywhere", &mut [&mut ann, &mut bob, &mut cat], |p| {
        p[1..].iter().all(|x| {
            got(
                x,
                |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Removed { .. }])),
            )
        })
    })
    .await;
    assert_eq!(cat.p.group_info().await.unwrap().unwrap().state, GroupState::Left);
    assert!(matches!(
        cat.p.group_send("still here").await,
        Err(CoreError::GroupLeft)
    ));
    ann.p.group_send("after the removal").await.unwrap();
    until("bob reads it", &mut [&mut ann, &mut bob, &mut cat], |p| {
        said(p[1], "ann", "after the removal")
    })
    .await;
    assert!(!said(&cat, "ann", "after the removal"));
    assert!(!knows(&bob, "cat").await, "bob forgot cat");

    // Bob leaves: the admin drops him from the roster with his signature.
    bob.p.group_leave().await.unwrap();
    assert_eq!(bob.p.group_info().await.unwrap().unwrap().state, GroupState::Left);
    until("ann drops bob", &mut [&mut ann, &mut bob], |_| true).await;
    for _ in 0..120 {
        if names(&ann).await == ["ann"] {
            break;
        }
        round(&mut [&mut ann, &mut bob]).await;
    }
    assert_eq!(names(&ann).await, ["ann"], "{:#?}", ann.events);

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
    assert_eq!(names(&eve).await, ["ann", "eve"]);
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

/// Every admin is gone: after 30 days without a change, the most senior
/// member makes itself an admin (docs/GROUPS.md §5.1). Clocks are moved
/// forward instead of waiting.
#[tokio::test(flavor = "multi_thread")]
async fn a_successor_takes_over_a_quiet_group() {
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
    // Ann is gone from now on. Too early: nobody may take over.
    assert!(matches!(
        bob.p.group_admin(GroupAction::TakeOver).await,
        Err(CoreError::NotSuccessorYet(_))
    ));
    let info = bob.p.group_info().await.unwrap().unwrap();
    assert!(info.take_over_at_ms.is_some());
    skip(&[&bob, &cat], 30 * 24 * 60 + 1);
    // Cat is second in line: she waits twice as long.
    assert!(matches!(
        cat.p.group_admin(GroupAction::TakeOver).await,
        Err(CoreError::NotSuccessorYet(_))
    ));
    assert_eq!(
        bob.p.group_admin(GroupAction::TakeOver).await.unwrap(),
        [Change::Promoted { name: "bob".into() }]
    );
    until("cat sees bob take over", &mut [&mut bob, &mut cat], |p| {
        got(
            p[1],
            |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Promoted { .. }])),
        )
    })
    .await;
    // Bob is a real admin now: he can mute cat (who joined after him)…
    bob.p
        .group_admin(GroupAction::Mute {
            name: "cat".into(),
            minutes: 10,
        })
        .await
        .unwrap();
    until("cat is muted", &mut [&mut bob, &mut cat], |p| {
        got(
            p[1],
            |e| matches!(e, Event::GroupUpdated { changes } if matches!(changes[..], [Change::Muted { .. }])),
        )
    })
    .await;
    // …but not ann, who joined before him.
    assert!(
        bob.p
            .group_admin(GroupAction::Demote { name: "ann".into() })
            .await
            .is_err()
    );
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
