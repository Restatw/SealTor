//! Relay mailboxes: mobile devices and offline peers. Since M4 the relay only
//! ever sees ciphertext.

mod common;
use common::*;
use sealtor_core::{Event, MessageState, Mode};
use sealtor_proto::{Frame, read_frame, write_frame};
use sealtor_transport::{TcpTransport, Transport};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[tokio::test(flavor = "multi_thread")]
async fn mobile_device_receives_via_relay_and_replies() {
    let relay = start_relay().await;
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice-desktop", Mode::Full);
    let (carol, mut crx) = make(dc.path(), "carol-phone", Mode::Mobile);
    alice.start().await.unwrap();

    // Carol (mobile) has no address, only a mailbox.
    assert!(carol.add_relay(&relay).await.unwrap());
    assert!(!carol.add_relay(&relay).await.unwrap(), "idempotent");
    alice
        .add_contact(&carol.invite().await.unwrap(), "carol")
        .await
        .unwrap();

    let id = alice.send("carol", "hi carol").await.unwrap();
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageRelayed { message_id, .. } if *message_id == id),
    )
    .await;
    assert_eq!(alice.history("carol", 1).await.unwrap()[0].state, MessageState::Relayed);

    // Carol's phone wakes up for a background fetch (workers never started).
    // The contact request (a control message) is not counted, the text is.
    assert_eq!(carol.fetch_once(Duration::from_secs(10)).await.unwrap(), 1);
    wait_for(&mut crx, |e| matches!(e, Event::ContactAutoAdded { .. })).await;
    let Event::MessageReceived { from, body, .. } =
        wait_for(&mut crx, |e| matches!(e, Event::MessageReceived { .. })).await
    else {
        unreachable!()
    };
    assert_eq!(body, "hi carol");

    // Mailbox was acked: a second fetch yields nothing new.
    assert_eq!(carol.fetch_once(Duration::from_secs(10)).await.unwrap(), 0);

    // Carol learned Alice's address from her (encrypted) introduction and replies directly.
    carol.send(&from, "hi alice").await.unwrap();
    carol.fetch_once(Duration::from_secs(10)).await.unwrap();
    let ev = wait_for(&mut arx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { ref body, ref from, .. } if body == "hi alice" && from == "carol"));
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_desktop_gets_message_from_relay_on_resume() {
    let relay = start_relay().await;
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice", Mode::Full);
    let (bob, mut brx) = make(db.path(), "bob", Mode::Full);

    bob.add_relay(&relay).await.unwrap();
    bob.start().await.unwrap();
    // With a mailbox, the invite omits bob's onion address.
    let invite = bob.invite().await.unwrap();
    bob.pause().await.unwrap(); // bob goes offline

    alice.start().await.unwrap();
    alice.add_contact(&invite, "bob").await.unwrap();
    assert_eq!(alice.contacts().await.unwrap()[0].devices[0].address, None);
    let id = alice.send("bob", "left while you were away").await.unwrap();
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageRelayed { message_id, .. } if *message_id == id),
    )
    .await;

    // Bob comes back: the mailbox worker drains on start.
    bob.resume().await.unwrap();
    let ev = wait_for(&mut brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { ref body, .. } if body == "left while you were away"));
}

#[tokio::test(flavor = "multi_thread")]
async fn after_handshake_online_peer_is_reached_directly() {
    let relay = start_relay().await;
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice", Mode::Full);
    let (bob, _brx) = make(db.path(), "bob", Mode::Full);
    bob.add_relay(&relay).await.unwrap();
    bob.start().await.unwrap();
    alice.start().await.unwrap();
    alice.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();

    // The request goes through bob's mailbox; bob answers with his address, encrypted.
    eventually("alice learns bob's address", || async {
        bob.fetch_once(Duration::from_secs(5)).await.ok();
        alice.contacts().await.unwrap()[0].devices[0].address.is_some()
    })
    .await;

    let id = alice.send("bob", "direct please").await.unwrap();
    let ev = wait_for(&mut arx, |e| {
        matches!(e, Event::MessageDelivered { message_id, .. } | Event::MessageRelayed { message_id, .. } if *message_id == id)
    })
    .await;
    assert!(
        matches!(ev, Event::MessageDelivered { .. }),
        "expected direct delivery, got {ev:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn unreachable_relay_keeps_message_queued() {
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice", Mode::Full);
    let (carol, _crx) = make(dc.path(), "carol", Mode::Mobile);
    // Relay address nobody listens on.
    let dead = {
        let l = TcpTransport::new("127.0.0.1:0", None).listen(&[0; 32]).await.unwrap();
        l.public_address()
    };
    carol.add_relay(&dead).await.unwrap();
    alice
        .add_contact(&carol.invite().await.unwrap(), "carol")
        .await
        .unwrap();
    alice.start().await.unwrap();
    alice.send("carol", "nowhere to go").await.unwrap();

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(alice.history("carol", 1).await.unwrap()[0].state, MessageState::Pending);
    while let Ok(e) = arx.try_recv() {
        assert!(!matches!(e, Event::MessageRelayed { .. }));
    }
}

/// A relay that records every deposited blob (what a malicious relay would see).
async fn recording_relay() -> (String, Arc<Mutex<Vec<Vec<u8>>>>) {
    let listener = TcpTransport::new("127.0.0.1:0", None).listen(&[0; 32]).await.unwrap();
    let addr = listener.public_address();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok(mut s) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                while let Ok(Some(f)) = read_frame(&mut s).await {
                    let reply = match f {
                        Frame::MailboxPut { blob, .. } => {
                            log.lock().unwrap().push(blob);
                            Frame::MailboxPutOk
                        }
                        Frame::MailboxFetch { .. } => Frame::MailboxItems { items: vec![] },
                        _ => Frame::Error { reason: "nope".into() },
                    };
                    if write_frame(&mut s, &reply).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn relay_sees_only_ciphertext() {
    let (relay, seen) = recording_relay().await;
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice-secret-device-name", Mode::Full);
    let (carol, _crx) = make(dc.path(), "carol", Mode::Mobile);
    carol.add_relay(&relay).await.unwrap();
    alice.start().await.unwrap();
    alice
        .add_contact(&carol.invite().await.unwrap(), "carol")
        .await
        .unwrap();
    let id = alice.send("carol", "the launch code is 0000").await.unwrap();
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageRelayed { message_id, .. } if *message_id == id),
    )
    .await;

    let blobs = seen.lock().unwrap().clone();
    assert!(blobs.len() >= 2, "contact request + message");
    let contains = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for b in &blobs {
        assert!(!contains(b, b"launch code"), "message text leaked to the relay");
        assert!(
            !contains(b, b"alice-secret-device-name"),
            "sender identity leaked to the relay"
        );
        assert!(!contains(b, b"127.0.0.1"), "sender address leaked to the relay");
        // Sealed sender: neither the sender device id nor the message id is visible.
        let alice_dev = hex::decode(alice.device_id_hex()).unwrap();
        assert!(!contains(b, &alice_dev), "sender device leaked to the relay");
        assert!(!contains(b, id.as_bytes()), "message id leaked to the relay");
        // Padded to a fixed size class.
        assert!(
            [1024, 4096, 16384, 65536].contains(&b.len()),
            "unpadded blob of {}",
            b.len()
        );
    }
}

/// Removing a contact rotates our mailboxes: the remaining contacts learn the
/// new one (encrypted), the removed one keeps only the old one.
async fn mailbox_of_alice(c: &sealtor_core::Core) -> [u8; 16] {
    c.contacts().await.unwrap()[0].devices[0].mailboxes[0].mailbox_id
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_contact_rotates_mailboxes() {
    let relay = start_relay().await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, mut arx) = make(dirs[0].path(), "alice", Mode::Full);
    let (bob, mut brx) = make(dirs[1].path(), "bob", Mode::Full);
    let (carol, mut crx) = make(dirs[2].path(), "carol", Mode::Full);
    alice.add_relay(&relay).await.unwrap();
    for c in [&alice, &bob, &carol] {
        c.start().await.unwrap();
    }
    // Invites with a mailbox carry no address: requests arrive via the relay.
    bob.add_contact(&alice.invite().await.unwrap(), "alice").await.unwrap();
    carol
        .add_contact(&alice.invite().await.unwrap(), "alice")
        .await
        .unwrap();
    eventually("alice accepted both", || async {
        alice.fetch_once(Duration::from_secs(5)).await.ok();
        alice.contacts().await.unwrap().len() == 2
    })
    .await;
    eventually("both know alice's mailbox", || async {
        let (b, c) = (bob.contacts().await.unwrap(), carol.contacts().await.unwrap());
        !b[0].devices[0].mailboxes.is_empty() && !c[0].devices[0].mailboxes.is_empty()
    })
    .await;
    let old = mailbox_of_alice(&bob).await;

    alice.remove_contact("bob").await.unwrap();
    eventually("carol learned alice's new mailbox", || async {
        mailbox_of_alice(&carol).await != old
    })
    .await;
    assert_eq!(mailbox_of_alice(&bob).await, old, "bob was not told");
    // Carol still reaches alice (through the new mailbox).
    carol.send("alice", "still friends").await.unwrap();
    let ev = wait_for(&mut arx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "still friends"));
    let _ = (&mut brx, &mut crx);
}

/// A file to a mobile device goes through its mailbox: more large envelopes
/// than one fetch reply may carry. Then one back, directly.
#[tokio::test(flavor = "multi_thread")]
async fn file_through_a_mailbox_and_back_directly() {
    let relay = start_relay().await;
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, mut arx) = make(da.path(), "alice", Mode::Full);
    let (carol, mut crx) = make(dc.path(), "carol", Mode::Mobile);
    alice.start().await.unwrap();
    carol.add_relay(&relay).await.unwrap();
    alice
        .add_contact(&carol.invite().await.unwrap(), "carol")
        .await
        .unwrap();

    let content: Vec<u8> = (0..300 * 1024).map(|i| (i % 253) as u8).collect();
    let sent = alice.send_file("carol", "photo.jpg", content.clone()).await.unwrap();
    assert_eq!(sent.chunks, 7);
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageRelayed { message_id, .. } if *message_id == sent.message_id),
    )
    .await;

    // Only the file counts as new (not the contact request, not the chunks).
    assert_eq!(carol.fetch_once(Duration::from_secs(20)).await.unwrap(), 1);
    let Event::FileReceived { from, name, size, .. } =
        wait_for(&mut crx, |e| matches!(e, Event::FileReceived { .. })).await
    else {
        unreachable!()
    };
    assert_eq!((name.as_str(), size), ("photo.jpg", content.len() as u64));
    wait_for(&mut crx, |e| matches!(e, Event::FileComplete { ok: true, .. })).await;
    assert_eq!(carol.file_data(sent.message_id).await.unwrap().1, content);

    let back = carol.send_file(&from, "reply.txt", b"thanks".to_vec()).await.unwrap();
    carol.fetch_once(Duration::from_secs(20)).await.unwrap();
    wait_for(&mut arx, |e| matches!(e, Event::FileComplete { ok: true, .. })).await;
    assert_eq!(alice.file_data(back.message_id).await.unwrap().1, b"thanks");
}

/// A private relay: mailboxes only with its access code, deposits from anyone.
#[tokio::test(flavor = "multi_thread")]
async fn private_relays_want_their_access_code() {
    use sealtor_core::CoreError;
    let code = [7u8; 16];
    let text = sealtor_proto::access_code_text(&code);
    let addr = free_port().await;
    let start = |access: [u8; 16]| {
        let addr = addr.clone();
        async move {
            let listener = TcpTransport::new(&addr, None).listen(&[0; 32]).await.unwrap();
            let store = sealtor_relay::new_store(sealtor_relay::Limits {
                access: Some(access),
                ..Default::default()
            });
            tokio::spawn(sealtor_relay::serve(listener, store)).abort_handle()
        }
    };
    let relay = start(code).await;
    let (da, dc) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, _arx) = make(da.path(), "alice", Mode::Full);
    let (carol, mut crx) = make(dc.path(), "carol", Mode::Mobile);
    alice.start().await.unwrap();

    // Without a code: refused once, reported, then left alone.
    carol.add_relay(&addr).await.unwrap();
    let _ = carol.fetch_once(Duration::from_secs(10)).await;
    let ev = wait_for(&mut crx, |e| matches!(e, Event::RelayAccessRefused { .. })).await;
    assert!(matches!(ev, Event::RelayAccessRefused { had_code: false, .. }));
    assert_eq!(carol.refused_relays(), vec![addr.clone()]);
    carol.remove_relay(&addr).await.unwrap();

    // A wrong code: the relay is not added.
    let wrong = sealtor_proto::access_code_text(&[8; 16]);
    assert!(matches!(
        carol.add_relay_with_code(&addr, Some(&wrong)).await,
        Err(CoreError::AccessRefused(_))
    ));
    assert!(carol.relays().is_empty());
    assert!(matches!(
        carol.add_relay_with_code(&addr, Some("not a code")).await,
        Err(CoreError::BadAccessCode)
    ));

    // The right code: a mailbox, and alice (no code) deposits into it.
    assert!(carol.add_relay_with_code(&addr, Some(&text)).await.unwrap());
    assert!(carol.refused_relays().is_empty());
    alice
        .add_contact(&carol.invite().await.unwrap(), "carol")
        .await
        .unwrap();
    alice.send("carol", "through a private relay").await.unwrap();
    let mut got = 0;
    for _ in 0..50 {
        got += carol.fetch_once(Duration::from_secs(10)).await.unwrap();
        if got > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(got, 1);

    // The operator changes the code and the relay restarts: the old code is refused…
    relay.abort();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let new = [9u8; 16];
    let _relay = start(new).await;
    let _ = carol.fetch_once(Duration::from_secs(10)).await;
    let ev = wait_for(&mut crx, |e| matches!(e, Event::RelayAccessRefused { .. })).await;
    assert!(matches!(ev, Event::RelayAccessRefused { had_code: true, .. }));
    // …until the user gives the new one.
    carol
        .set_relay_code(&addr, &sealtor_proto::access_code_text(&new))
        .await
        .unwrap();
    assert!(carol.refused_relays().is_empty());
    carol.fetch_once(Duration::from_secs(10)).await.unwrap();
    assert!(carol.refused_relays().is_empty());
}
