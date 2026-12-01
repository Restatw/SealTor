//! `Local`: the API on an in-process core.

use sealtor_api::{Api, AppEvent, Local, NetStatus, TorState};
use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_transport::TcpTransport;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

fn open(dir: &Path, name: &str) -> Arc<Local> {
    Core::init_with_kdf(dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
    let (core, events) = Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Full,
    })
    .unwrap();
    Local::new(Arc::new(core), events)
}

async fn wait_for(rx: &mut UnboundedReceiver<AppEvent>, pred: impl Fn(&AppEvent) -> bool) -> AppEvent {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let e = rx.recv().await.expect("event channel closed");
            if pred(&e) {
                return e;
            }
        }
    })
    .await
    .expect("timed out waiting for event")
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_and_events_through_the_api() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (open(da.path(), "alice-laptop"), open(db.path(), "bob-desktop"));
    let (mut arx, mut brx) = (alice.events(), bob.events());
    alice.core().start().await.unwrap();
    bob.core().start().await.unwrap();
    wait_for(&mut arx, |e| matches!(e, AppEvent::Core(Event::Listening { .. }))).await;
    wait_for(&mut brx, |e| matches!(e, AppEvent::Core(Event::Listening { .. }))).await;
    assert!(alice.net_status().await.unwrap().listening.is_some());

    let info = alice.info().await.unwrap();
    assert_eq!(info.device_name, "alice-laptop");
    assert!(info.primary);
    assert_eq!(info.device_id.len(), 32);

    let a: &dyn Api = alice.as_ref();
    let b: &dyn Api = bob.as_ref();
    let stored = a.add_contact(&b.invite().await.unwrap(), "bob").await.unwrap();
    assert_eq!(stored, "bob");
    wait_for(&mut brx, |e| {
        matches!(e, AppEvent::Core(Event::ContactAutoAdded { .. }))
    })
    .await;
    let contacts = a.contacts().await.unwrap();
    assert_eq!(contacts.len(), 1);
    assert_eq!(contacts[0].name, "bob");
    assert!(!contacts[0].verified);

    let id = a.send("bob", "hello").await.unwrap();
    let AppEvent::Core(Event::MessageReceived { from, body, .. }) =
        wait_for(&mut brx, |e| matches!(e, AppEvent::Core(Event::MessageReceived { .. }))).await
    else {
        unreachable!()
    };
    assert_eq!(body, "hello");
    let history = b.history(&from, 10).await.unwrap();
    assert_eq!(history.last().unwrap().message_id, id);
    assert_eq!(history.last().unwrap().body, "hello");

    let f = a.send_file("bob", "notes.txt", b"file body".to_vec()).await.unwrap();
    wait_for(&mut brx, |e| {
        matches!(e, AppEvent::Core(Event::FileComplete { ok: true, .. }))
    })
    .await;
    let got = b.file_data(f.message_id).await.unwrap();
    assert_eq!(
        (got.name.as_str(), got.data.as_slice()),
        ("notes.txt", &b"file body"[..])
    );
}

#[test]
fn net_status_follows_events() {
    let mut s = NetStatus::default();
    s.apply(&AppEvent::TorProgress {
        pct: 40,
        what: "dir".into(),
    });
    s.apply(&AppEvent::NetFailed("no network".into()));
    assert_eq!(s.tor, TorState::Failed("no network".into()));
    s.apply(&AppEvent::TorReady);
    s.apply(&AppEvent::Core(Event::RelayStatus {
        relay: "r:1".into(),
        reachable: true,
    }));
    s.apply(&AppEvent::Started);
    assert_eq!(s.tor, TorState::Ready);
    assert!(s.started && s.error.is_none());
    assert_eq!(s.relays.get("r:1"), Some(&true));
}
