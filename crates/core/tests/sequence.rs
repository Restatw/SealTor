//! Conversation sequence numbers and recovery (PROTOCOL.md §8): messages a
//! relay lost come back, through the receiver's report or the sender's
//! redeposit. Timers are shrunk with `test_fast_sequence` ("days" are seconds).

mod common;
use common::*;
use sealtor_core::{Core, DeliverySetting, Event, MessageState, Mode};
use sealtor_transport::{TcpTransport, Transport};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

/// A relay that forgets what it holds after `ttl`.
async fn forgetful_relay(ttl: Duration) -> String {
    let listener = TcpTransport::new("127.0.0.1:0", None).listen(&[0; 32]).await.unwrap();
    let addr = listener.public_address();
    let store = sealtor_relay::new_store(sealtor_relay::Limits {
        ttl,
        ..Default::default()
    });
    tokio::spawn(sealtor_relay::serve(listener, store));
    addr
}

async fn fetch(c: &Core) -> usize {
    c.fetch_once(Duration::from_secs(10)).await.unwrap()
}

/// Two phones (relays only) that know each other and both take part in §8:
/// each sent the other a sequenced message. Returns the names they gave each other.
async fn pair(
    alice: &Core,
    bob: &Core,
    arx: &mut UnboundedReceiver<Event>,
    brx: &mut UnboundedReceiver<Event>,
) -> (String, String) {
    alice.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();
    alice.send("bob", "hello").await.unwrap();
    fetch(alice).await;
    fetch(bob).await;
    let Event::ContactAutoAdded { name } = wait_for(brx, |e| matches!(e, Event::ContactAutoAdded { .. })).await else {
        unreachable!()
    };
    wait_for(brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    bob.send(&name, "hi").await.unwrap();
    fetch(bob).await;
    fetch(alice).await;
    wait_for(arx, |e| matches!(e, Event::MessageReceived { .. })).await;
    ("bob".into(), name)
}

async fn phones(
    relay: &str,
) -> (
    tempfile::TempDir,
    tempfile::TempDir,
    Core,
    UnboundedReceiver<Event>,
    Core,
    UnboundedReceiver<Event>,
) {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, arx) = make(da.path(), "alice", Mode::Mobile);
    let (bob, brx) = make(db.path(), "bob", Mode::Mobile);
    for c in [&alice, &bob] {
        c.test_fast_sequence();
        assert!(c.add_relay(relay).await.unwrap());
    }
    (da, db, alice, arx, bob, brx)
}

/// A message the relay lost is found missing by the receiver (a later one
/// arrived), reported, and sent again; the later one is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn a_gap_is_reported_and_filled() {
    let relay = forgetful_relay(Duration::from_secs(2)).await;
    let (_da, _db, alice, mut arx, bob, mut brx) = phones(&relay).await;
    let (to_bob, _) = pair(&alice, &bob, &mut arx, &mut brx).await;
    // A redeposit (6 "days" = 6 s here) must not be what brings it back.
    alice.set_delivery(DeliverySetting::RedepositDays(6)).await.unwrap();

    let lost = alice.send(&to_bob, "one").await.unwrap();
    fetch(&alice).await;
    tokio::time::sleep(Duration::from_millis(2500)).await; // gone from the relay
    let two = alice.send(&to_bob, "two").await.unwrap();
    fetch(&alice).await;

    fetch(&bob).await;
    let ev = wait_for(&mut brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { ref body, .. } if body == "two"));

    // Bob reports the gap, alice sends "one" again, bob gets it, well
    // before a redeposit could.
    let started = std::time::Instant::now();
    eventually("bob gets the lost message", || async {
        fetch(&bob).await;
        fetch(&alice).await;
        bob.history("alice", 10)
            .await
            .unwrap()
            .iter()
            .any(|m| m.message_id == lost)
    })
    .await;
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    // Both are confirmed in the end, also through the relay.
    eventually("alice sees both delivered", || async {
        fetch(&bob).await;
        fetch(&alice).await;
        let h = alice.history(&to_bob, 10).await.unwrap();
        [lost, two].iter().all(|id| {
            h.iter()
                .any(|m| m.message_id == *id && m.state == MessageState::Delivered)
        })
    })
    .await;
    // Nothing was shown twice.
    let h = bob.history("alice", 10).await.unwrap();
    assert_eq!(h.iter().filter(|m| m.message_id == lost).count(), 1);
}

/// The last message is lost and nothing follows it: the sender deposits it
/// again after the redeposit time.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_tail_is_redeposited() {
    let relay = forgetful_relay(Duration::from_secs(2)).await;
    let (_da, _db, alice, mut arx, bob, mut brx) = phones(&relay).await;
    let (to_bob, _) = pair(&alice, &bob, &mut arx, &mut brx).await;
    // Let the pairing's confirmations settle first.
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(300)).await;
        fetch(&bob).await;
        fetch(&alice).await;
    }
    alice.set_delivery(DeliverySetting::RedepositDays(3)).await.unwrap();

    let id = alice.send(&to_bob, "last words").await.unwrap();
    fetch(&alice).await;
    tokio::time::sleep(Duration::from_millis(2500)).await; // gone from the relay
    assert_eq!(fetch(&bob).await, 0, "the relay lost it");

    // Three "days" after it was deposited, alice deposits it again.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    eventually("bob gets the redeposited message", || async {
        fetch(&alice).await;
        fetch(&bob).await;
        bob.history("alice", 10)
            .await
            .unwrap()
            .iter()
            .any(|m| m.message_id == id)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn delivery_settings_are_checked() {
    let d = tempfile::tempdir().unwrap();
    let (c, _rx) = make(d.path(), "c", Mode::Mobile);
    let s = c.delivery_settings().await.unwrap();
    assert_eq!((s.confirmations, s.redeposit_days, s.keep_days), (true, 3, 30));
    for bad in [
        DeliverySetting::RedepositDays(0),
        DeliverySetting::RedepositDays(7),
        DeliverySetting::KeepDays(6),
        DeliverySetting::KeepDays(91),
    ] {
        assert!(c.set_delivery(bad).await.is_err(), "{bad:?}");
    }
    c.set_delivery(DeliverySetting::Confirmations(false)).await.unwrap();
    c.set_delivery(DeliverySetting::KeepDays(60)).await.unwrap();
    let s = c.delivery_settings().await.unwrap();
    assert_eq!((s.confirmations, s.keep_days), (false, 60));
}
