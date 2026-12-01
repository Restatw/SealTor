//! M2: Argon2id unlock, passphrase change (incl. crash recovery), M1 upgrade, HLC ordering.

use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_crypto::{AccountKey, DeviceCert, DeviceKey};
use sealtor_storage::{DbKey, LocalIdentity, Store};
use sealtor_transport::TcpTransport;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn cfg(dir: &Path, pass: &str, mode: Mode) -> CoreConfig {
    CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase(pass),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode,
    }
}

fn init(dir: &Path, pass: &str, name: &str) {
    Core::init_with_kdf(dir, &DbSecret::passphrase(pass), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn change_passphrase() {
    let d = tempfile::tempdir().unwrap();
    init(d.path(), "old", "dev");
    {
        let (core, _rx) = Core::open(cfg(d.path(), "old", Mode::Mobile)).unwrap();
        core.change_passphrase("new", Some(KdfParams::INSECURE_TEST_ONLY))
            .await
            .unwrap();
    }
    assert!(Core::open(cfg(d.path(), "old", Mode::Mobile)).is_err());
    let (core, _rx) = Core::open(cfg(d.path(), "new", Mode::Mobile)).unwrap();
    assert_eq!(core.device_name(), "dev");
    assert!(!d.path().join("sealtor.kdf.new").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn interrupted_change_before_rekey_keeps_old_passphrase() {
    let d = tempfile::tempdir().unwrap();
    init(d.path(), "old", "dev");
    // Simulate a crash right after writing the new key file, before the re-key:
    // a stale `.new` file with a different salt is left behind.
    let cur = std::fs::read_to_string(d.path().join("sealtor.kdf")).unwrap();
    let stale = cur
        .lines()
        .map(|l| {
            if l.starts_with("salt ") {
                format!("salt {}", "ab".repeat(16))
            } else {
                l.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(d.path().join("sealtor.kdf.new"), stale).unwrap();

    // A typo must not destroy the pending file...
    assert!(Core::open(cfg(d.path(), "typo", Mode::Mobile)).is_err());
    assert!(d.path().join("sealtor.kdf.new").exists());
    // ...the real old passphrase works and cleans it up.
    Core::open(cfg(d.path(), "old", Mode::Mobile)).unwrap();
    assert!(!d.path().join("sealtor.kdf.new").exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn m1_database_is_upgraded_to_argon2() {
    let d = tempfile::tempdir().unwrap();
    // Build an M1-style database: SQLCipher passphrase, no key file.
    {
        let account = AccountKey::generate();
        let device = DeviceKey::generate();
        let cert = DeviceCert::issue(&account, device.public(), "legacy", 0);
        let mut s = Store::open(&d.path().join("sealtor.db"), DbKey::LegacyPassphrase("pw")).unwrap();
        s.init_identity(
            &LocalIdentity {
                account_id: account.id(),
                account_secret: account.to_bytes().to_vec(),
                device_id: device.id(),
                device_secret: device.to_bytes().to_vec(),
                device_cert: cert.to_bytes().unwrap(),
                device_name: "legacy".into(),
            },
            0,
        )
        .unwrap();
    }
    assert!(!d.path().join("sealtor.kdf").exists());
    {
        let (core, _rx) = Core::open(cfg(d.path(), "pw", Mode::Mobile)).unwrap();
        assert_eq!(core.device_name(), "legacy");
    }
    assert!(d.path().join("sealtor.kdf").exists());
    assert!(Store::open(&d.path().join("sealtor.db"), DbKey::LegacyPassphrase("pw")).is_err());
    Core::open(cfg(d.path(), "pw", Mode::Mobile)).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn reply_sorts_after_message_and_survives_restart() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    init(da.path(), "a", "alice");
    init(db.path(), "b", "bob");
    let (alice, mut arx) = Core::open(cfg(da.path(), "a", Mode::Full)).unwrap();
    let (bob, mut brx) = Core::open(cfg(db.path(), "b", Mode::Full)).unwrap();
    alice.start().await.unwrap();
    bob.start().await.unwrap();

    alice.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();
    for i in 0..5 {
        alice.send("bob", &format!("a{i}")).await.unwrap();
    }
    let mut got = 0;
    let mut alice_name = String::new();
    while got < 5 {
        if let Some(Event::MessageReceived { from, .. }) =
            tokio::time::timeout(Duration::from_secs(10), brx.recv()).await.unwrap()
        {
            alice_name = from;
            got += 1;
        }
    }
    bob.send(&alice_name, "reply").await.unwrap();
    loop {
        if let Some(Event::MessageReceived { .. }) =
            tokio::time::timeout(Duration::from_secs(10), arx.recv()).await.unwrap()
        {
            break;
        }
    }

    let bodies = |h: Vec<sealtor_core::StoredMessage>| {
        h.into_iter()
            .map(|m| String::from_utf8(m.body).unwrap())
            .collect::<Vec<_>>()
    };
    let expected = vec!["a0", "a1", "a2", "a3", "a4", "reply"];
    assert_eq!(bodies(alice.history("bob", 10).await.unwrap()), expected);
    assert_eq!(bodies(bob.history(&alice_name, 10).await.unwrap()), expected);

    // Same order on both devices because both sort by the sender's HLC.
    let ha: Vec<u64> = alice.history("bob", 10).await.unwrap().iter().map(|m| m.hlc).collect();
    let hb: Vec<u64> = bob
        .history(&alice_name, 10)
        .await
        .unwrap()
        .iter()
        .map(|m| m.hlc)
        .collect();
    assert_eq!(ha, hb);
    assert!(ha.windows(2).all(|w| w[0] < w[1]));

    // After a restart the clock continues above everything stored.
    drop(alice);
    let (alice, _arx) = Core::open(cfg(da.path(), "a", Mode::Mobile)).unwrap();
    alice.send("bob", "after restart").await.unwrap();
    let h = alice.history("bob", 10).await.unwrap();
    assert_eq!(
        String::from_utf8(h.last().unwrap().body.clone()).unwrap(),
        "after restart"
    );
}
