//! One account on two devices, over the TCP mock transport: linking, fan-out,
//! sent-message sync, revocation.

mod common;
use common::*;
use sealtor_core::{Event, Mode};

#[tokio::test(flavor = "multi_thread")]
async fn link_chat_sync_and_revoke() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, mut lrx) = make(dirs[0].path(), "laptop", Mode::Full);
    let (phone, mut prx) = make(dirs[1].path(), "phone", Mode::Full);
    let (bob, mut brx) = make(dirs[2].path(), "bob", Mode::Full);
    for c in [&laptop, &phone, &bob] {
        c.start().await.unwrap();
    }
    // Bob calls her "alice"; her laptop auto-adds him as "bob".
    assert_eq!(connect(&bob, &laptop, &mut lrx, "alice").await, "bob");

    // The phone shows a code, the laptop (primary) enters it.
    let code = phone.link_code().await.unwrap();
    assert_eq!(laptop.link_device(&code).await.unwrap(), "phone");
    wait_for(&mut prx, |e| matches!(e, Event::Linked { .. })).await;
    assert_eq!(phone.account_id_hex(), laptop.account_id_hex());
    eventually("bob knows both of alice's devices", || async {
        bob.contacts().await.unwrap()[0].devices.len() == 2
    })
    .await;
    eventually("the phone knows bob", || async {
        phone.contacts().await.unwrap().iter().any(|c| c.name == "bob")
    })
    .await;

    // Bob → Alice reaches both devices.
    bob.send("alice", "hi alice").await.unwrap();
    for rx in [&mut lrx, &mut prx] {
        let ev = wait_for(rx, |e| matches!(e, Event::MessageReceived { .. })).await;
        assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "hi alice"));
    }
    // Alice answers from the phone: Bob gets it, the laptop sees the copy.
    phone.send("bob", "sent from my phone").await.unwrap();
    let ev = wait_for(&mut brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "sent from my phone"));
    let ev = wait_for(&mut lrx, |e| matches!(e, Event::SentFromOtherDevice { .. })).await;
    assert!(matches!(ev, Event::SentFromOtherDevice { to, .. } if to == "bob"));
    let hist = laptop.history("bob", 10).await.unwrap();
    assert_eq!(hist.len(), 2);
    assert!(!hist[0].outgoing && hist[1].outgoing);

    // The laptop revokes the phone: Bob forgets it, the phone's messages are refused.
    laptop.revoke_device("phone").await.unwrap();
    eventually("bob dropped the phone", || async {
        bob.contacts().await.unwrap()[0].devices.len() == 1
    })
    .await;
    phone.send("bob", "still me").await.unwrap();
    bob.send("alice", "laptop only").await.unwrap();
    let ev = wait_for(&mut lrx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "laptop only"));
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        bob.history("alice", 10)
            .await
            .unwrap()
            .iter()
            .all(|m| m.body != b"still me")
    );
}
