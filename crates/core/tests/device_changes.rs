//! A contact's account gaining a device, or being restored from its recovery
//! phrase, is shown to the user and undoes "verified": both are also what
//! someone holding the contact's keys would do.

mod common;
use common::*;
use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_transport::TcpTransport;
use std::sync::Arc;
use tokio::sync::mpsc::UnboundedReceiver;

/// No `ContactDevicesChanged` among the events so far.
fn none_so_far(rx: &mut UnboundedReceiver<Event>) {
    while let Ok(e) = rx.try_recv() {
        assert!(!matches!(e, Event::ContactDevicesChanged { .. }), "{e:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_of_a_contact_is_shown_and_unverifies_it() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, mut lrx) = make(dirs[0].path(), "laptop", Mode::Full);
    let (phone, mut prx) = make(dirs[1].path(), "phone", Mode::Full);
    let (bob, mut brx) = make(dirs[2].path(), "bob", Mode::Full);
    for c in [&laptop, &phone, &bob] {
        c.start().await.unwrap();
    }
    assert_eq!(connect(&bob, &laptop, &mut lrx, "alice").await, "bob");
    bob.set_verified("alice", true).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    none_so_far(&mut brx); // meeting an account is not a change

    let code = phone.link_code().await.unwrap();
    laptop.link_device(&code).await.unwrap();
    wait_for(&mut prx, |e| matches!(e, Event::Linked { .. })).await;

    let ev = wait_for(&mut brx, |e| matches!(e, Event::ContactDevicesChanged { .. })).await;
    let Event::ContactDevicesChanged {
        name,
        added,
        recovered,
        was_verified,
    } = ev
    else {
        unreachable!()
    };
    assert_eq!(name, "alice");
    assert_eq!(added, vec![phone.device_id_hex()[..8].to_owned()]);
    assert!(!recovered && was_verified);
    assert!(!bob.contacts().await.unwrap()[0].verified);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restored_account_is_shown_as_such() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, mut lrx) = make(dirs[0].path(), "laptop", Mode::Full);
    let (bob, mut brx) = make(dirs[1].path(), "bob", Mode::Full);
    for c in [&laptop, &bob] {
        c.start().await.unwrap();
    }
    assert_eq!(connect(&bob, &laptop, &mut lrx, "alice").await, "bob");
    bob.set_verified("alice", true).await.unwrap();
    let phrase = laptop.recovery_phrase().await.unwrap();

    // Every device lost: the account comes back on a new one from its phrase.
    laptop.pause().await.unwrap();
    let dir = dirs[2].path();
    let secret = DbSecret::passphrase("pw");
    Core::init_recovered(dir, &secret, "laptop-2", &phrase, KdfParams::INSECURE_TEST_ONLY).unwrap();
    let (restored, _rrx) = Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret,
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Full,
    })
    .unwrap();
    restored.start().await.unwrap();
    none_so_far(&mut brx);

    // Bob accepts an invite from the restored account.
    bob.add_contact(&restored.invite().await.unwrap(), "alice")
        .await
        .unwrap();
    let ev = wait_for(&mut brx, |e| matches!(e, Event::ContactDevicesChanged { .. })).await;
    assert!(matches!(
        ev,
        Event::ContactDevicesChanged {
            recovered: true,
            was_verified: true,
            ..
        }
    ));
    let alice = &bob.contacts().await.unwrap()[0];
    assert!(!alice.verified);
    assert_eq!(alice.devices.len(), 1, "the lost laptop is forgotten");
}
