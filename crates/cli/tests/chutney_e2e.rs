//! End to end over real onion services on a private Tor network (chutney):
//! relay, contact request through a mailbox, direct onion delivery both ways,
//! and a second device linked into an account; and groups of personas, mixed
//! (onion to onion once both are up) and Tor-only (no relay at all).
//!
//! Skipped unless `SEALTOR_ARTI_CONFIG` points at the network's `arti.toml`;
//! run it with `docker compose --profile e2e run --rm e2e`.
#![cfg(feature = "tor")]

use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_transport::Transport;
use sealtor_transport::arti::{ArtiConfig, ArtiTransport};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

const WAIT: Duration = Duration::from_secs(300);

async fn tor(dir: &Path, nickname: &str, port: u16, cfg: &Path) -> Arc<ArtiTransport> {
    let t = ArtiTransport::bootstrap(
        ArtiConfig {
            state_dir: dir.join("state"),
            cache_dir: dir.join("cache"),
            nickname: nickname.into(),
            port,
            extra_config: Some(cfg.to_path_buf()),
        },
        |_, _| {},
    )
    .await
    .expect("bootstrap on the private network");
    Arc::new(t)
}

async fn device(dir: &Path, name: &str, mode: Mode, cfg: &Path) -> (Core, UnboundedReceiver<Event>) {
    Core::init_with_kdf(dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
    let transport = tor(&dir.join("tor"), "sealtor", 7000, cfg).await;
    Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport,
        mode,
    })
    .unwrap()
}

async fn wait_for<F: Fn(&Event) -> bool>(who: &str, rx: &mut UnboundedReceiver<Event>, pred: F) -> Event {
    tokio::time::timeout(WAIT, async {
        loop {
            let e = rx.recv().await.expect("event channel closed");
            eprintln!("[{who}] {e:?}");
            if pred(&e) {
                return e;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{who}: timed out"))
}

fn config() -> Option<PathBuf> {
    let cfg = ArtiConfig::extra_config_from_env();
    if cfg.is_none() {
        eprintln!("SEALTOR_ARTI_CONFIG not set: skipping the chutney end-to-end test");
    }
    cfg
}

#[tokio::test(flavor = "multi_thread")]
async fn private_tor_network_end_to_end() {
    let Some(cfg) = config() else { return };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    // Kept (not deleted on return): background Tor tasks still write their
    // state while the runtime shuts down. The e2e container is thrown away anyway.
    let root = tempfile::tempdir().unwrap().keep();

    // Relay: a memory-only mailbox store behind its own onion service.
    let relay_tor = tor(&root.join("relay"), "sealtor-relay", 7100, &cfg).await;
    let listener = relay_tor.listen(&[42; 32]).await.unwrap();
    let relay = listener.public_address();
    eprintln!("relay at {relay}");
    tokio::spawn(sealtor_relay::serve(
        listener,
        sealtor_relay::new_store(Default::default()),
    ));

    let (alice, mut arx) = device(&root.join("alice"), "alice-laptop", Mode::Full, &cfg).await;
    let (bob, mut brx) = device(&root.join("bob"), "bob", Mode::Full, &cfg).await;
    alice.start().await.unwrap();
    bob.start().await.unwrap();
    bob.add_relay(&relay).await.unwrap();

    // Bob's invite has only his mailbox (no address): the request goes via the relay.
    alice.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();
    alice.send("bob", "hello over tor").await.unwrap();
    wait_for("bob", &mut brx, |e| matches!(e, Event::ContactAutoAdded { .. })).await;
    let ev = wait_for("bob", &mut brx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "hello over tor"));

    // Bob answers directly to Alice's onion address (learned encrypted).
    bob.send("alice-laptop", "hi alice").await.unwrap();
    let ev = wait_for("alice", &mut arx, |e| matches!(e, Event::MessageReceived { .. })).await;
    assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "hi alice"));

    // A phone (mobile mode, mailbox only) joins Alice's account.
    let (phone, mut prx) = device(&root.join("phone"), "alice-phone", Mode::Mobile, &cfg).await;
    phone.start().await.unwrap();
    phone.add_relay(&relay).await.unwrap();
    alice.link_device(&phone.link_code().await.unwrap()).await.unwrap();
    wait_for("phone", &mut prx, |e| matches!(e, Event::Linked { .. })).await;
    assert_eq!(phone.account_id_hex(), alice.account_id_hex());

    // Once Bob knows the phone, his messages reach both of Alice's devices.
    tokio::time::timeout(WAIT, async {
        while bob.contacts().await.unwrap()[0].devices.len() < 2 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    })
    .await
    .expect("bob learns alice's phone");
    bob.send("alice-laptop", "to both of you").await.unwrap();
    for (who, rx) in [("alice", &mut arx), ("phone", &mut prx)] {
        let ev = wait_for(who, rx, |e| matches!(e, Event::MessageReceived { .. })).await;
        assert!(matches!(ev, Event::MessageReceived { body, .. } if body == "to both of you"));
    }
}

/// A persona of `main`, on the same Tor client, its events collected.
async fn persona(main: &Core, label: &str, transport: Arc<ArtiTransport>) -> (Core, Arc<std::sync::Mutex<Vec<Event>>>) {
    let open = main.create_persona(label).await.unwrap();
    let (p, mut rx) = Core::open(CoreConfig {
        data_dir: open.data_dir,
        secret: open.secret,
        transport,
        mode: Mode::Mobile,
    })
    .unwrap();
    p.test_without_send_delays().await.unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let s = seen.clone();
    let who = label.to_owned();
    tokio::spawn(async move {
        while let Some(e) = rx.recv().await {
            eprintln!("[{who}] {e:?}");
            s.lock().unwrap().push(e);
        }
    });
    (p, seen)
}

/// Fetches the personas' mail until `cond` holds (personas fetch only every
/// 1–3 minutes by themselves).
async fn until(what: &str, ps: &[&Core], cond: impl Fn() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !cond() {
            for p in ps {
                let _ = p.fetch_once(Duration::from_secs(60)).await;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting until {what}"))
}

fn has(seen: &std::sync::Mutex<Vec<Event>>, f: impl Fn(&Event) -> bool) -> bool {
    seen.lock().unwrap().iter().any(f)
}

/// Groups over real onion services (docs/GROUPS.md §8): a mixed group, whose
/// members end up talking onion to onion, and a Tor-only group without any
/// relay. Each person's main account and personas share one Tor client.
#[tokio::test(flavor = "multi_thread")]
async fn groups_over_onion_services() {
    use sealtor_core::GroupTransport;
    let Some(cfg) = config() else { return };
    let root = tempfile::tempdir().unwrap().keep();

    let relay_tor = tor(&root.join("relay"), "sealtor-relay", 7100, &cfg).await;
    let listener = relay_tor.listen(&[43; 32]).await.unwrap();
    let relay = listener.public_address();
    tokio::spawn(sealtor_relay::serve(
        listener,
        sealtor_relay::new_store(Default::default()),
    ));

    // Main accounts in mobile mode: only the personas have onion services.
    let mut people = Vec::new();
    for name in ["ann", "bob"] {
        let dir = root.join(name);
        Core::init_with_kdf(&dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
        let t = tor(&dir.join("tor"), "sealtor", 7000, &cfg).await;
        let (main, _rx) = Core::open(CoreConfig {
            data_dir: dir.clone(),
            secret: DbSecret::passphrase("pw"),
            transport: t.clone(),
            mode: Mode::Mobile,
        })
        .unwrap();
        people.push((main, t));
    }
    let (ann_main, ann_tor) = &people[0];
    let (bob_main, bob_tor) = &people[1];

    // Mixed: through the relay at first, onion to onion once both are up.
    let (ann, ann_seen) = persona(ann_main, "ann-mixed", ann_tor.clone()).await;
    let (bob, bob_seen) = persona(bob_main, "bob-mixed", bob_tor.clone()).await;
    for p in [&ann, &bob] {
        p.add_relay(&relay).await.unwrap();
        p.start().await.unwrap();
    }
    ann.create_group("mixed", "ann", GroupTransport::Mixed).await.unwrap();
    let code = ann.group_invite(1, false).await.unwrap();
    bob.join_group(&code, "bob").await.unwrap();
    until("bob is in the mixed group", &[&ann, &bob], || {
        has(&bob_seen, |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    // Keep writing until a copy is delivered directly (not relayed): the
    // onion services take a while to be published.
    for i in 0.. {
        let id = bob.group_send(&format!("hello {i}")).await.unwrap();
        let direct = |e: &Event| matches!(e, Event::MessageDelivered { message_id, .. } if *message_id == id);
        let done = |e: &Event| matches!(e, Event::MessageDelivered { message_id, .. } | Event::MessageRelayed { message_id, .. } if *message_id == id);
        until("the copy left", &[&ann, &bob], || has(&bob_seen, done)).await;
        if has(&bob_seen, direct) {
            break;
        }
        assert!(i < 30, "no copy went directly");
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    until("ann reads bob", &[&ann, &bob], || {
        has(
            &ann_seen,
            |e| matches!(e, Event::GroupMessage { from, .. } if from == "bob"),
        )
    })
    .await;

    // Tor only: no relay anywhere.
    let (ann2, ann2_seen) = persona(ann_main, "ann-tor", ann_tor.clone()).await;
    let (bob2, bob2_seen) = persona(bob_main, "bob-tor", bob_tor.clone()).await;
    for p in [&ann2, &bob2] {
        p.start().await.unwrap();
    }
    ann2.create_group("tor only", "ann", GroupTransport::Tor).await.unwrap();
    assert!(ann2.relays().is_empty());
    let code = ann2.group_invite(1, false).await.unwrap();
    bob2.join_group(&code, "bob").await.unwrap();
    until("bob is in the Tor-only group", &[&ann2, &bob2], || {
        has(&bob2_seen, |e| matches!(e, Event::GroupJoined { .. }))
    })
    .await;
    ann2.group_send("no relay here").await.unwrap();
    until("bob reads it", &[&ann2, &bob2], || {
        has(
            &bob2_seen,
            |e| matches!(e, Event::GroupMessage { body, .. } if body == "no relay here"),
        )
    })
    .await;
    assert!(!has(&ann2_seen, |e| matches!(e, Event::MessageRelayed { .. })));
}
