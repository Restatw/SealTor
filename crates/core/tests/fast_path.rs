//! Fast path: negotiated over the normal channel, then messages flow over
//! QUIC even when the normal channel is down.

mod common;
use async_trait::async_trait;
use common::*;
use sealtor_core::{
    Core, CoreConfig, CoreError, DbSecret, Event, FastOption, FastOverride, FastState, KdfParams, Mode,
};
use sealtor_transport::{Address, BoxStream, Lane, Listener, ServiceKey, TcpTransport, Transport};
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::sync::mpsc::UnboundedReceiver;

/// TCP whose outgoing connections can be cut (like losing Tor).
struct Cuttable {
    tcp: TcpTransport,
    down: Arc<AtomicBool>,
}

#[async_trait]
impl Transport for Cuttable {
    async fn listen(&self, key: &ServiceKey) -> io::Result<Box<dyn Listener>> {
        self.tcp.listen(key).await
    }
    async fn connect(&self, addr: &Address, lane: Lane) -> io::Result<BoxStream> {
        if self.down.load(Ordering::SeqCst) {
            return Err(io::Error::new(io::ErrorKind::ConnectionRefused, "cut"));
        }
        self.tcp.connect(addr, lane).await
    }
}

fn open(dir: &Path, name: &str, down: &Arc<AtomicBool>) -> (Core, UnboundedReceiver<Event>) {
    Core::init_with_kdf(dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
    Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(Cuttable {
            tcp: TcpTransport::new("127.0.0.1:0", None),
            down: down.clone(),
        }),
        mode: Mode::Full,
    })
    .unwrap()
}

/// Two started cores that are contacts. Returns the name bob has for alice.
async fn pair(
    da: &Path,
    db: &Path,
    down: &Arc<AtomicBool>,
) -> (Core, UnboundedReceiver<Event>, Core, UnboundedReceiver<Event>, String) {
    let (alice, arx) = open(da, "alice", down);
    let (bob, mut brx) = open(db, "bob", down);
    alice.start().await.unwrap();
    bob.start().await.unwrap();
    let name = connect(&alice, &bob, &mut brx, "bob").await;
    (alice, arx, bob, brx, name)
}

async fn fast_on(c: &Core) {
    c.set_fast(None, true).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn messages_use_the_fast_path_when_both_allow_it() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let down = Arc::new(AtomicBool::new(false));
    let (alice, mut arx, bob, mut brx, alice_name) = pair(da.path(), db.path(), &down).await;
    fast_on(&alice).await;
    fast_on(&bob).await;

    alice.fast_connect("bob").await.unwrap();
    let ev = wait_for(&mut arx, |e| matches!(e, Event::FastPath { .. })).await;
    let Event::FastPath {
        contact,
        state: FastState::Open { path, .. },
    } = ev
    else {
        panic!("expected an open fast path, got {ev:?}")
    };
    assert_eq!((contact.as_str(), path), ("bob", FastOption::Lan));
    wait_for(&mut brx, |e| {
        matches!(
            e,
            Event::FastPath {
                state: FastState::Open { .. },
                ..
            }
        )
    })
    .await;
    assert_eq!(alice.fast_sessions().await.unwrap().len(), 1);
    assert_eq!(bob.fast_sessions().await.unwrap()[0].contact, alice_name);

    // The normal channel goes down; both directions still deliver.
    down.store(true, Ordering::SeqCst);
    let id = alice.send("bob", "over quic").await.unwrap();
    wait_for(
        &mut brx,
        |e| matches!(e, Event::MessageReceived { body, .. } if body == "over quic"),
    )
    .await;
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageDelivered { message_id, .. } if *message_id == id),
    )
    .await;
    bob.send(&alice_name, "and back").await.unwrap();
    wait_for(
        &mut arx,
        |e| matches!(e, Event::MessageReceived { body, .. } if body == "and back"),
    )
    .await;

    // Turning it off closes the session at once.
    bob.set_fast(None, false).await.unwrap();
    assert!(bob.fast_sessions().await.unwrap().is_empty());
    wait_for(&mut arx, |e| {
        matches!(
            e,
            Event::FastPath {
                state: FastState::Closed,
                ..
            }
        )
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_contact_that_does_not_allow_it_declines() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let down = Arc::new(AtomicBool::new(false));
    let (alice, mut arx, bob, _brx, alice_name) = pair(da.path(), db.path(), &down).await;
    fast_on(&alice).await;
    fast_on(&bob).await;
    // Bob turns LAN off for alice only.
    bob.set_contact_fast(&alice_name, FastOption::Lan, FastOverride::Off)
        .await
        .unwrap();

    alice.fast_connect("bob").await.unwrap();
    let ev = wait_for(&mut arx, |e| matches!(e, Event::FastPath { .. })).await;
    assert!(
        matches!(
            ev,
            Event::FastPath {
                state: FastState::Declined,
                ..
            }
        ),
        "{ev:?}"
    );
    assert!(alice.fast_sessions().await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn global_settings_are_the_ceiling() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let down = Arc::new(AtomicBool::new(false));
    let (alice, _arx, _bob, _brx, _) = pair(da.path(), db.path(), &down).await;

    // Off by default: nothing is offered, and a contact cannot turn it on.
    assert!(!alice.fast_settings().await.unwrap().enabled);
    assert!(matches!(alice.fast_connect("bob").await, Err(CoreError::FastOff)));
    let e = alice.set_contact_fast("bob", FastOption::Lan, FastOverride::On).await;
    assert!(matches!(e, Err(CoreError::FastNotGlobal("lan"))), "{e:?}");

    // With the master switch on but LAN off globally, still nothing.
    fast_on(&alice).await;
    alice.set_fast(Some(FastOption::Lan), false).await.unwrap();
    assert!(matches!(alice.fast_connect("bob").await, Err(CoreError::FastOff)));
    assert!(
        alice
            .set_contact_fast("bob", FastOption::Lan, FastOverride::On)
            .await
            .is_err()
    );

    // Globally on: the contact may choose.
    alice.set_fast(Some(FastOption::Lan), true).await.unwrap();
    alice
        .set_contact_fast("bob", FastOption::Lan, FastOverride::On)
        .await
        .unwrap();
    let o = alice.contact_fast("bob").await.unwrap();
    assert!(o.contains(&(FastOption::Lan, FastOverride::On)));
    assert!(o.contains(&(FastOption::Direct, FastOverride::Inherit)));
}
