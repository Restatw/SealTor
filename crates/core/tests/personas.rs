//! Personas (docs/GROUPS.md §3): separate accounts kept by the main account.

mod common;
use common::*;
use sealtor_core::{Core, CoreConfig, CoreError, Event, Mode, PersonaOpen};
use sealtor_transport::TcpTransport;
use std::sync::Arc;
use std::time::Duration;

fn open(p: PersonaOpen) -> (Core, tokio::sync::mpsc::UnboundedReceiver<Event>) {
    Core::open(CoreConfig {
        data_dir: p.data_dir,
        secret: p.secret,
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        // Asked for Full: a persona is always Mobile anyway.
        mode: Mode::Full,
    })
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn personas_are_created_opened_and_deleted() {
    let d = tempfile::tempdir().unwrap();
    let (main, _rx) = make(d.path(), "laptop", Mode::Full);
    assert!(!main.is_persona());
    assert!(main.personas().await.unwrap().is_empty());

    let created = main.create_persona("book club").await.unwrap();
    let info = created.info.clone();
    assert_eq!(info.label, "book club");
    assert!(created.data_dir.starts_with(d.path().join("personas")));
    assert!(matches!(
        main.create_persona("book club").await,
        Err(CoreError::LabelTaken(_))
    ));
    assert!(matches!(main.create_persona(" ").await, Err(CoreError::BadLabel)));

    let (persona, _prx) = open(created);
    assert!(persona.is_persona());
    assert_eq!(persona.mode(), Mode::Mobile);
    assert_eq!(persona.device_name(), "device");
    assert_ne!(persona.account_id_hex(), main.account_id_hex());
    assert!(matches!(
        persona.set_fast(None, true).await,
        Err(CoreError::PersonaNoFast)
    ));
    assert!(matches!(persona.personas().await, Err(CoreError::PersonaNotMain)));
    assert!(matches!(
        persona.create_persona("nested").await,
        Err(CoreError::PersonaNotMain)
    ));

    // Still open: cannot be deleted.
    assert!(matches!(main.delete_persona(&info.id).await, Err(CoreError::Busy)));
    assert_eq!(main.personas().await.unwrap(), vec![info.clone()]);
    drop(persona);

    // Reopening from the main account's list works, then deletion does.
    let again = main.persona_configs().await.unwrap().remove(0);
    let dir = again.data_dir.clone();
    drop(open(again));
    assert_eq!(main.delete_persona(&info.id).await.unwrap(), info);
    assert!(!dir.exists());
    assert!(main.personas().await.unwrap().is_empty());
    assert!(matches!(
        main.delete_persona(&info.id).await,
        Err(CoreError::UnknownPersona(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_persona_receives_through_its_relay_mailbox() {
    let relay = start_relay().await;
    let (dm, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (main, _mrx) = make(dm.path(), "laptop", Mode::Full);
    let (bob, _brx) = make(db.path(), "bob", Mode::Full);
    bob.start().await.unwrap();

    let (persona, mut prx) = open(main.create_persona("club").await.unwrap());
    assert!(persona.add_relay(&relay).await.unwrap());
    bob.add_contact(&persona.invite().await.unwrap(), "anon").await.unwrap();
    bob.send("anon", "hello, whoever you are").await.unwrap();

    // The persona has no address: everything waits in its mailbox.
    let mut got = 0;
    for _ in 0..50 {
        got += persona.fetch_once(Duration::from_secs(10)).await.unwrap();
        if got > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(got, 1);
    wait_for(&mut prx, |e| matches!(e, Event::ContactAutoAdded { .. })).await;
    let ev = wait_for(&mut prx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "hello, whoever you are"));
    // The main account knows nothing of it.
    assert!(main.contacts().await.unwrap().is_empty());
}
