//! Two clients over the TCP mock transport: contact handshake, E2EE chat, offline queueing.

mod common;
use common::*;
use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, MessageState, Mode};
use sealtor_transport::TcpTransport;
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread")]
async fn alice_and_bob_chat() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice-laptop", Mode::Full);
    let (bob, mut brx) = make(db.path(), "bob-desktop", Mode::Full);
    alice.start().await.unwrap();
    bob.start().await.unwrap();

    alice.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();
    let id = alice.send("bob", "hello bob").await.unwrap();

    // Bob accepts Alice because she presented his one-time invite token.
    let Event::ContactAutoAdded { name } = wait_for(&mut brx, |e| matches!(e, Event::ContactAutoAdded { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(name, "alice-laptop");
    let Event::MessageReceived {
        from, body, message_id, ..
    } = wait_for(&mut brx, |e| matches!(e, Event::MessageReceived { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(
        (from.as_str(), body.as_str(), message_id),
        ("alice-laptop", "hello bob", id)
    );
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageDelivered { message_id, .. } if *message_id == id),
    )
    .await;

    bob.send(&from, "hi alice").await.unwrap();
    let ev = wait_for(&mut arx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { ref body, ref from, .. } if body == "hi alice" && from == "bob"));

    // Control messages (contact request, routes) never show up in history.
    let hist = alice.history("bob", 10).await.unwrap();
    assert_eq!(hist.len(), 2);
    assert!(hist[0].outgoing && !hist[1].outgoing);

    // Both sides compute the same safety number; verifying is a local flag.
    assert_eq!(
        alice.safety_number("bob").await.unwrap(),
        bob.safety_number(&from).await.unwrap()
    );
    alice.set_verified("bob", true).await.unwrap();
    assert!(alice.contacts().await.unwrap()[0].verified);
}

#[tokio::test(flavor = "multi_thread")]
async fn queued_until_peer_comes_online() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, _arx) = make(da.path(), "alice", Mode::Full);
    // Fixed address, like an onion service.
    let (bob, mut brx) = make_on(db.path(), "bob", Mode::Full, &free_port().await);

    bob.start().await.unwrap();
    let invite = bob.invite().await.unwrap();
    bob.pause().await.unwrap();

    alice.start().await.unwrap();
    alice.add_contact(&invite, "bob").await.unwrap();
    alice.send("bob", "are you there?").await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(alice.history("bob", 10).await.unwrap()[0].state, MessageState::Pending);

    // Alice's outbox retries (with backoff) until bob is back.
    bob.resume().await.unwrap();
    let ev = wait_for(&mut brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { ref body, .. } if body == "are you there?"));
}

#[tokio::test(flavor = "multi_thread")]
async fn new_address_is_announced_to_contacts() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, _arx) = make(da.path(), "alice", Mode::Full);
    let (bob, mut brx) = make(db.path(), "bob", Mode::Full);
    alice.start().await.unwrap();
    bob.start().await.unwrap();
    let alice_name = connect(&alice, &bob, &mut brx, "bob").await;
    let old = bob_address(&alice).await;

    // Bob rotates: new listener address, sent to Alice encrypted.
    bob.rotate_routes().await.unwrap();
    eventually("alice learns bob's new address", || async {
        bob_address(&alice).await != old
    })
    .await;
    alice.send("bob", "found you").await.unwrap();
    let ev = wait_for(&mut brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(
        matches!(ev, Event::MessageReceived { ref body, ref from, .. } if body == "found you" && *from == alice_name)
    );
}

async fn bob_address(alice: &Core) -> Option<String> {
    alice.contacts().await.unwrap()[0].devices[0].address.clone()
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_contact_loses_access_others_keep_it() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, mut arx) = make(dirs[0].path(), "alice", Mode::Full);
    let (bob, mut brx) = make(dirs[1].path(), "bob", Mode::Full);
    let (carol, mut crx) = make(dirs[2].path(), "carol", Mode::Full);
    for c in [&alice, &bob, &carol] {
        c.start().await.unwrap();
    }
    let a_for_bob = connect(&alice, &bob, &mut brx, "bob").await;
    let a_for_carol = connect(&alice, &carol, &mut crx, "carol").await;
    // Wait until bob and carol both know alice's address (routes reply).
    for (who, name) in [(&bob, &a_for_bob), (&carol, &a_for_carol)] {
        eventually("contact knows alice's address", || async {
            who.contacts()
                .await
                .unwrap()
                .iter()
                .any(|c| &c.name == name && c.devices[0].address.is_some())
        })
        .await;
    }

    alice.remove_contact("bob").await.unwrap(); // also rotates alice's address
    assert_eq!(alice.contacts().await.unwrap().len(), 1);

    // Carol is told the new address and still gets through.
    carol.send(&a_for_carol, "still friends").await.unwrap();
    let ev = wait_for(&mut arx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { ref body, .. } if body == "still friends"));

    // Bob only has the old address, and alice no longer knows him.
    bob.send(&a_for_bob, "hello?").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    while let Ok(e) = arx.try_recv() {
        assert!(
            !matches!(e, Event::MessageReceived { .. }),
            "removed contact got through: {e:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_passphrase_fails() {
    let d = tempfile::tempdir().unwrap();
    Core::init_with_kdf(
        d.path(),
        &DbSecret::passphrase("right"),
        "x",
        KdfParams::INSECURE_TEST_ONLY,
    )
    .unwrap();
    let r = Core::open(CoreConfig {
        data_dir: d.path().to_path_buf(),
        secret: DbSecret::passphrase("wrong"),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    });
    assert!(r.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_process_per_data_dir() {
    let d = tempfile::tempdir().unwrap();
    let (core, _rx) = common::make(d.path(), "x", Mode::Mobile);
    let second = Core::open(CoreConfig {
        data_dir: d.path().to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    });
    assert!(matches!(second, Err(sealtor_core::CoreError::Busy)));
    drop(core);
    let reopened = Core::open(CoreConfig {
        data_dir: d.path().to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    });
    assert!(reopened.is_ok(), "the lock is released when the core is dropped");
}
