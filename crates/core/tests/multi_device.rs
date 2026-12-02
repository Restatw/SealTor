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

/// A relay on a fixed address, so it can be "restarted" (with an empty store).
async fn relay_on(addr: &str) -> tokio::task::JoinHandle<std::io::Result<()>> {
    use sealtor_transport::{TcpTransport, Transport};
    let listener = TcpTransport::new(addr, None).listen(&[0; 32]).await.unwrap();
    tokio::spawn(sealtor_relay::serve(
        listener,
        sealtor_relay::new_store(Default::default()),
    ))
}

/// The `Link` to a new device may fail at first (here: its relay restarted
/// and forgot its mailbox). Messages queued for that device afterwards must
/// not overtake it, or the device, not yet part of the account, refuses them
/// as requests from a stranger and they are lost for good.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_overtakes_a_link_that_has_to_be_retried() {
    let addr = free_port().await;
    let relay = relay_on(&addr).await;
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, mut lrx) = make(dirs[0].path(), "laptop", Mode::Full);
    let (phone, mut prx) = make(dirs[1].path(), "phone", Mode::Mobile);
    let (carol, _crx) = make(dirs[2].path(), "carol", Mode::Full);
    laptop.start().await.unwrap();
    carol.start().await.unwrap();
    phone.add_relay(&addr).await.unwrap();
    phone.fetch_once(std::time::Duration::from_secs(5)).await.unwrap(); // mailbox registered

    // The relay goes away: the Link cannot be deposited and is retried later.
    relay.abort();
    let _ = relay.await;
    let code = phone.link_code().await.unwrap();
    laptop.link_device(&code).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_secs(7)).await;

    // Meanwhile a new contact: its sync to the phone is queued after the Link.
    assert_eq!(connect(&carol, &laptop, &mut lrx, "alice").await, "carol");

    // The relay is back, empty; the phone registers its mailbox again.
    let _relay = relay_on(&addr).await;
    eventually("the phone joined and knows carol", || async {
        let _ = phone.fetch_once(std::time::Duration::from_secs(5)).await;
        phone.contacts().await.unwrap().iter().any(|c| c.name == "carol")
    })
    .await;
    assert_eq!(phone.account_id_hex(), laptop.account_id_hex());
    wait_for(&mut prx, |e| matches!(e, Event::Linked { .. })).await;
}
