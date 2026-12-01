//! Offline tests: messages are sealed from one store and opened on another
//! directly, so every authorization rule can be exercised without a network.
use crate::Event;
use crate::payload::{Content, Intro, Payload};
use sealtor_crypto::DeviceList;
use sealtor_storage::MessageState;

use super::*;
use crate::{Core, CoreConfig, CoreError, DbSecret, Invite, KdfParams, LinkRequest, Mode};
use sealtor_crypto::{AccountKey, DeviceBundle, DeviceKey, OlmCiphertext};
use sealtor_transport::TcpTransport;
use std::sync::Arc;

fn core(dir: &std::path::Path, name: &str) -> Core {
    Core::init_with_kdf(dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
    Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    })
    .unwrap()
    .0
}

/// Like [`core`], reachable through a (never contacted) relay mailbox, so
/// others queue messages for it.
async fn reachable(dir: &std::path::Path, name: &str) -> Core {
    let c = core(dir, name);
    c.add_relay(&format!("relay.invalid:{name}")).await.unwrap();
    c
}

async fn invite(c: &Core) -> String {
    c.add_relay("relay.invalid:1").await.unwrap();
    c.invite().await.unwrap()
}

type Opening = std::result::Result<Opened, String>;

/// Seals everything `from` has queued for `to` and opens it on `to`.
async fn deliver(from: &Core, to: &Core) -> Vec<Opening> {
    let target = to.inner.me().device_id;
    let (fi, ti) = (from.inner.clone(), to.inner.clone());
    let sealed: Vec<Vec<u8>> = from
        .inner
        .db_core(move |s| {
            let due = s.due_outbox(u64::MAX / 2, 100)?;
            let mut out = Vec::new();
            for item in due.into_iter().filter(|i| i.target_device == target) {
                out.push(s.atomic(|s| seal(s, &fi, &item, 1))?.envelope()?);
                s.mark_delivered(&item.message.message_id, &item.target_device)?;
            }
            Ok(out)
        })
        .await
        .unwrap();
    to.inner
        .db_core(move |s| {
            sealed
                .iter()
                .map(|b| s.atomic(|s| open(s, &ti, &unseal(&ti, b).unwrap(), 2)))
                .collect()
        })
        .await
        .unwrap()
}

/// Delivers between all `cores` until every outbox is empty (a network where
/// everyone is online). Messages to devices outside `cores` are dropped.
async fn pump(cores: &[&Core]) -> Vec<Opening> {
    let mut all = Vec::new();
    for _ in 0..30 {
        let mut any = false;
        for from in cores {
            let fi = from.inner.clone();
            let sealed: Vec<(Uuid, [u8; 16], Vec<u8>)> = from
                .inner
                .db_core(move |s| {
                    let mut out = Vec::new();
                    for item in s.due_outbox(u64::MAX / 2, 1000)? {
                        let bytes = prepare(s, &fi, &item, 1)?.envelope()?;
                        out.push((item.message.message_id, item.target_device, bytes));
                    }
                    Ok(out)
                })
                .await
                .unwrap();
            for (id, dev, bytes) in sealed {
                any = true;
                let r = match cores.iter().find(|c| c.inner.me().device_id == dev) {
                    Some(to) => {
                        let ti = to.inner.clone();
                        to.inner
                            .db_core(move |s| s.atomic(|s| open(s, &ti, &unseal(&ti, &bytes).unwrap(), 2)))
                            .await
                            .unwrap()
                    }
                    None => Err("offline".into()),
                };
                if let Err(e) = &r {
                    eprintln!("pump: {} -> {}: {e}", from.device_name(), crate::short_hex(&dev));
                }
                let ok = r.is_ok();
                from.inner
                    .db(move |s| {
                        if ok {
                            s.mark_delivered(&id, &dev)
                        } else {
                            s.mark_rejected(&id, &dev)
                        }
                    })
                    .await
                    .unwrap();
                all.push(r);
            }
        }
        if !any {
            return all;
        }
    }
    panic!("messages kept flowing: sync loop?");
}

fn texts(rs: &[Opening]) -> Vec<String> {
    rs.iter()
        .flat_map(|r| match r {
            Ok(Opened::Accepted { events, .. }) => events.clone(),
            _ => vec![],
        })
        .filter_map(|e| match e {
            Event::MessageReceived { body, .. } => Some(body),
            _ => None,
        })
        .collect()
}

fn auto_added(rs: &[Opening]) -> Vec<String> {
    rs.iter()
        .flat_map(|r| match r {
            Ok(Opened::Accepted { events, .. }) => events.clone(),
            _ => vec![],
        })
        .filter_map(|e| match e {
            Event::ContactAutoAdded { name } => Some(name),
            _ => None,
        })
        .collect()
}

fn accepted(r: &Opening) -> bool {
    matches!(r, Ok(Opened::Accepted { .. }))
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_then_conversation() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (core(da.path(), "alice"), core(db.path(), "bob"));
    bob.add_contact(&invite(&alice).await, "alice").await.unwrap();
    let r = deliver(&bob, &alice).await;
    assert_eq!(auto_added(&r), ["bob"]);
    // Alice's automatic routes reply confirms the session on Bob's side.
    assert!(deliver(&alice, &bob).await.iter().all(accepted));
    bob.send("alice", "hello").await.unwrap();
    let r = deliver(&bob, &alice).await;
    assert_eq!((texts(&r), auto_added(&r).len()), (vec!["hello".to_string()], 0));
    assert_eq!(
        alice.safety_number("bob").await.unwrap(),
        bob.safety_number("alice").await.unwrap()
    );
}

/// The copies of one message in several mailboxes, and its retries, are
/// separate envelopes with no bytes in common, yet carry the same Olm message
/// (so the ratchet advanced once) and are de-duplicated by the receiver.
#[tokio::test(flavor = "multi_thread")]
async fn every_copy_of_a_message_gets_its_own_envelope() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (core(da.path(), "alice"), core(db.path(), "bob"));
    bob.add_contact(&invite(&alice).await, "alice").await.unwrap();
    deliver(&bob, &alice).await;
    deliver(&alice, &bob).await;
    bob.send("alice", "hello").await.unwrap();

    let target = alice.inner.me().device_id;
    let bi = bob.inner.clone();
    let copies: Vec<Vec<u8>> = bob
        .inner
        .db_core(move |s| {
            let mut out = Vec::new();
            for _ in 0..2 {
                // As a retry sees it: due again, with the cached Olm message.
                let item = s
                    .due_outbox(u64::MAX / 2, 100)?
                    .into_iter()
                    .find(|i| i.target_device == target)
                    .unwrap();
                let ready = prepare(s, &bi, &item, 1)?;
                out.push(ready.envelope()?);
                out.push(ready.envelope()?);
            }
            Ok(out)
        })
        .await
        .unwrap();

    for (i, a) in copies.iter().enumerate() {
        for b in &copies[i + 1..] {
            assert_eq!(a.len(), b.len(), "same size bucket");
            assert_ne!(a[..32], b[..32], "a new ephemeral key each time");
            let same = a.iter().zip(b.iter()).filter(|(x, y)| x == y).count();
            assert!(same < a.len() / 32, "no shared ciphertext ({same} equal bytes)");
        }
    }
    let ai = alice.inner.clone();
    let opened: Vec<Sealed> = copies.iter().map(|c| unseal(&ai, c).unwrap()).collect();
    assert!(
        opened
            .windows(2)
            .all(|w| w[0].ciphertext == w[1].ciphertext && w[0].message_id == w[1].message_id)
    );
    let r: Vec<Opening> = alice
        .inner
        .db_core(move |s| opened.iter().map(|o| s.atomic(|s| open(s, &ai, o, 2))).collect())
        .await
        .unwrap();
    assert_eq!(texts(&r), ["hello"]);
    assert!(r[1..].iter().all(|o| matches!(o, Ok(Opened::Duplicate))));
}

#[tokio::test(flavor = "multi_thread")]
async fn invite_admits_exactly_one_device() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let alice = core(dirs[0].path(), "alice");
    let (bob, carol) = (core(dirs[1].path(), "bob"), core(dirs[2].path(), "carol"));
    let inv = invite(&alice).await;
    bob.add_contact(&inv, "alice").await.unwrap();
    carol.add_contact(&inv, "alice").await.unwrap();
    assert!(deliver(&bob, &alice).await.iter().all(accepted));
    let r = deliver(&carol, &alice).await;
    assert!(
        matches!(&r[..], [Err(why)] if why.contains("invite")),
        "{:?}",
        r.iter().map(|x| x.as_ref().err()).collect::<Vec<_>>()
    );
    assert_eq!(alice.contacts().await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_without_invite_is_refused() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (core(da.path(), "alice"), core(db.path(), "bob"));
    let mut inv = Invite::decode(&invite(&alice).await).unwrap();
    inv.token = [0; 16]; // public keys alone are not enough
    bob.add_contact(&inv.encode(), "alice").await.unwrap();
    assert!(deliver(&bob, &alice).await.iter().all(|r| r.is_err()));
    assert!(alice.contacts().await.unwrap().is_empty());
}

/// Mallory knows Bob's public bundle and Alice's invite, and claims to be
/// Bob's device. Without Bob's Olm identity secret, Alice refuses.
#[tokio::test(flavor = "multi_thread")]
async fn impersonating_a_known_device_is_refused() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (core(da.path(), "alice"), core(db.path(), "bob"));
    let alice_inv = Invite::decode(&invite(&alice).await).unwrap();
    bob.add_contact(&alice_inv.encode(), "alice").await.unwrap();
    assert!(deliver(&bob, &alice).await.iter().all(accepted));

    let bob_bundle = bob.inner.me().bundle.clone();
    let bob_list = bob.inner.db_core(|s| own_list(s)).await.unwrap();
    let (mallory, _, _) = OlmAccount::generate();
    let mut session = mallory
        .outbound(&alice_inv.bundle.olm_identity, &alice_inv.bundle.olm_fallback)
        .unwrap();
    let forge = |intro: Option<Intro>, session: &mut OlmSession| {
        let payload = Payload {
            message_id: Uuid::new_v4(),
            sender_account: bob.inner.me().account_id,
            counter: 1,
            sent_at_ms: 1,
            hlc: 1,
            intro,
            content: Content::Text("send me money".into()),
        };
        let (kind, ciphertext) = session
            .encrypt(&postcard::to_stdvec(&payload).unwrap())
            .unwrap()
            .to_parts();
        Sealed {
            message_id: payload.message_id,
            sender_device: bob.inner.me().device_id,
            recipient_device: alice.inner.me().device_id,
            kind,
            ciphertext,
        }
    };
    let with_bobs_intro = forge(
        Some(Intro {
            bundle: bob_bundle.clone(),
            list: bob_list.clone(),
            token: None,
            routes: Routes {
                version: u64::MAX,
                address: Some("mallory:1".into()),
                mailboxes: vec![],
            },
        }),
        &mut session,
    );
    let bare = forge(None, &mut session);
    // A bundle of Mallory's own keys signed by Mallory's device key can't
    // carry Bob's device id.
    let fake_dev = DeviceKey::generate();
    let fake_account = AccountKey::generate();
    let fake_cert = sealtor_crypto::DeviceCert::issue(&fake_account, fake_dev.public(), "bob", 1);
    let (_, ik, fb) = OlmAccount::generate();
    let self_signed = forge(
        Some(Intro {
            bundle: DeviceBundle::issue(&fake_dev, fake_cert, ik, fb),
            list: DeviceList::issue(&fake_account, 1, vec![fake_dev.public()]),
            token: None,
            routes: Routes {
                version: 1,
                address: None,
                mailboxes: vec![],
            },
        }),
        &mut session,
    );
    let ai = alice.inner.clone();
    let results: Vec<_> = alice
        .inner
        .db_core(move |s| {
            [with_bobs_intro, bare, self_signed]
                .iter()
                .map(|m| s.atomic(|s| open(s, &ai, m, 3)))
                .collect::<Result<Vec<_>>>()
        })
        .await
        .unwrap();
    for r in &results {
        assert!(r.is_err(), "forgery accepted");
    }
    // Nothing changed: Bob's routes were not hijacked.
    let bob_dev = &alice.contacts().await.unwrap()[0].devices[0];
    assert_ne!(bob_dev.address.as_deref(), Some("mallory:1"));
    assert!(alice.history("bob", 10).await.unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn removed_contact_cannot_come_back_with_old_invite() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (core(da.path(), "alice"), core(db.path(), "bob"));
    let inv = invite(&alice).await;
    bob.add_contact(&inv, "alice").await.unwrap();
    assert!(deliver(&bob, &alice).await.iter().all(accepted));
    alice.remove_contact("bob").await.unwrap();
    bob.send("alice", "still there?").await.unwrap();
    assert!(deliver(&bob, &alice).await.iter().all(|r| r.is_err()));
    // Re-adding with the same (redeemed) invite: a fresh session, same token.
    let bob2 = bob;
    bob2.remove_contact("alice").await.unwrap();
    bob2.add_contact(&inv, "alice").await.unwrap();
    assert!(deliver(&bob2, &alice).await.iter().all(|r| r.is_err()));
    assert!(alice.contacts().await.unwrap().is_empty());
}

// ------------------------------------------------------------------ multi-device

/// Alice's laptop (primary) and a fresh phone, linked; Bob is a contact of the laptop.
async fn alice_two_devices_and_bob(dirs: &[tempfile::TempDir]) -> (Core, Core, Core) {
    let (laptop, phone, bob) = (
        reachable(dirs[0].path(), "laptop").await,
        reachable(dirs[1].path(), "phone").await,
        reachable(dirs[2].path(), "bob").await,
    );
    bob.add_contact(&laptop.invite().await.unwrap(), "alice").await.unwrap();
    pump(&[&laptop, &bob]).await;
    let code = phone.link_code().await.unwrap();
    assert_eq!(laptop.link_device(&code).await.unwrap(), "phone");
    let r = pump(&[&laptop, &phone, &bob]).await;
    assert!(
        r.iter().all(accepted),
        "{:?}",
        r.iter().filter_map(|r| r.as_ref().err()).collect::<Vec<_>>()
    );
    (laptop, phone, bob)
}

async fn history_bodies(c: &Core, with: &str) -> Vec<(bool, String)> {
    c.history(with, 50)
        .await
        .unwrap()
        .into_iter()
        .map(|m| (m.outgoing, String::from_utf8(m.body).unwrap()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn linked_device_joins_account_and_conversations() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, bob) = alice_two_devices_and_bob(&dirs).await;
    assert_eq!(phone.account_id_hex(), laptop.account_id_hex());
    assert!(laptop.is_primary() && !phone.is_primary());
    assert_eq!(laptop.devices().await.unwrap().len(), 2);
    assert_eq!(phone.devices().await.unwrap().len(), 2);
    // The phone got the contact from the laptop, and Bob learned the phone.
    let pc = phone.contacts().await.unwrap();
    assert_eq!((pc.len(), pc[0].name.as_str()), (1, "bob"));
    assert_eq!(bob.contacts().await.unwrap()[0].devices.len(), 2);
    assert_eq!(
        phone.safety_number("bob").await.unwrap(),
        laptop.safety_number("bob").await.unwrap()
    );

    // Bob writes to Alice: both devices receive it.
    bob.send("alice", "hi alice").await.unwrap();
    let r = pump(&[&laptop, &phone, &bob]).await;
    assert_eq!(texts(&r), ["hi alice", "hi alice"]);
    // Alice answers from the phone: Bob gets it, the laptop gets a copy.
    phone.send("bob", "from my phone").await.unwrap();
    let r = pump(&[&laptop, &phone, &bob]).await;
    assert_eq!(texts(&r), ["from my phone"]);
    let both = vec![(false, "hi alice".to_string()), (true, "from my phone".to_string())];
    assert_eq!(history_bodies(&laptop, "bob").await, both);
    assert_eq!(history_bodies(&phone, "bob").await, both);
    // A copy is not a delivery: the phone's own message is delivered (to Bob).
    let h = phone.history("bob", 10).await.unwrap();
    assert_eq!(h[1].state, MessageState::Delivered);
}

#[tokio::test(flavor = "multi_thread")]
async fn contacts_added_on_either_device_reach_the_other() {
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, _bob) = alice_two_devices_and_bob(&dirs).await;
    let carol = reachable(dirs[3].path(), "carol").await;
    // Carol accepts the phone's invite; the laptop learns Carol, and Carol the laptop.
    carol
        .add_contact(&phone.invite().await.unwrap(), "alice")
        .await
        .unwrap();
    pump(&[&laptop, &phone, &carol]).await;
    let names: Vec<_> = laptop.contacts().await.unwrap().into_iter().map(|c| c.name).collect();
    assert_eq!(names, ["bob", "carol"]);
    assert_eq!(carol.contacts().await.unwrap()[0].devices.len(), 2);
    carol.send("alice", "hello both").await.unwrap();
    assert_eq!(texts(&pump(&[&laptop, &phone, &carol]).await).len(), 2);

    // Verification and removal follow too.
    laptop.set_verified("carol", true).await.unwrap();
    pump(&[&laptop, &phone, &carol]).await;
    assert!(
        phone
            .contacts()
            .await
            .unwrap()
            .iter()
            .any(|c| c.name == "carol" && c.verified)
    );
    phone.remove_contact("carol").await.unwrap();
    pump(&[&laptop, &phone, &carol]).await;
    let names: Vec<_> = laptop.contacts().await.unwrap().into_iter().map(|c| c.name).collect();
    assert_eq!(names, ["bob"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn revoked_device_is_dropped_everywhere() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, bob) = alice_two_devices_and_bob(&dirs).await;
    assert!(matches!(
        phone.revoke_device("laptop").await,
        Err(CoreError::NotPrimary)
    ));
    assert_eq!(laptop.revoke_device("phone").await.unwrap(), "phone");
    pump(&[&laptop, &bob]).await;
    assert_eq!(laptop.devices().await.unwrap().len(), 1);
    assert_eq!(bob.contacts().await.unwrap()[0].devices.len(), 1);
    // The (stolen) phone still has keys and sessions, but nobody listens any more.
    phone.send("bob", "it's me, send the files").await.unwrap();
    let r = pump(&[&phone, &bob]).await;
    assert!(texts(&r).is_empty() && r.iter().any(|r| r.is_err()));
    bob.send("alice", "only the laptop gets this").await.unwrap();
    let r = pump(&[&laptop, &phone, &bob]).await;
    assert_eq!(texts(&r), ["only the laptop gets this"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn linking_needs_the_code_and_the_primary() {
    let dirs: Vec<_> = (0..4).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, _bob) = alice_two_devices_and_bob(&dirs).await;
    let tablet = reachable(dirs[3].path(), "tablet").await;
    let code = tablet.link_code().await.unwrap();
    // Only the primary holds the account key.
    assert!(matches!(phone.link_device(&code).await, Err(CoreError::NotPrimary)));
    // A guessed token is refused by the new device; it stays on its own account.
    let mut forged = LinkRequest::decode(&code).unwrap();
    forged.token = [7; 16];
    let before = tablet.account_id_hex();
    laptop.link_device(&forged.encode()).await.unwrap();
    pump(&[&laptop, &tablet]).await;
    assert_eq!(tablet.account_id_hex(), before);
    // A device with contacts cannot be linked away from them.
    assert!(matches!(laptop.link_code().await, Err(CoreError::NotFresh)));
}

#[tokio::test(flavor = "multi_thread")]
async fn fallback_key_rotation_reaches_contacts_and_old_keys_expire() {
    let dirs: Vec<_> = (0..2).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob) = (
        reachable(dirs[0].path(), "alice").await,
        reachable(dirs[1].path(), "bob").await,
    );
    bob.add_contact(&alice.invite().await.unwrap(), "alice").await.unwrap();
    pump(&[&alice, &bob]).await;
    let fb_of_alice = || async { bob.contacts().await.unwrap()[0].devices[0].olm_fallback.unwrap() };
    let fb0 = fb_of_alice().await;
    assert_eq!(fb0, alice.inner.me().bundle.olm_fallback);

    // Not due yet: nothing happens.
    assert!(!alice.inner.rotate_fallback(false).await.unwrap());
    assert!(alice.inner.rotate_fallback(true).await.unwrap());
    let fb1 = alice.inner.me().bundle.olm_fallback;
    assert_ne!(fb0, fb1);
    let r = pump(&[&alice, &bob]).await;
    assert!(r.iter().all(accepted));
    assert_eq!(fb_of_alice().await, fb1, "bob learned the new signed bundle");
    // The conversation goes on over the existing session.
    bob.send("alice", "still here").await.unwrap();
    assert_eq!(texts(&pump(&[&alice, &bob]).await), ["still here"]);

    // Someone holding the bundle from two rotations ago cannot start a session.
    alice.inner.rotate_fallback(true).await.unwrap();
    let alice_ik = alice.inner.me().bundle.olm_identity;
    let (mallory, _, _) = OlmAccount::generate();
    let ct = |fb: &[u8; 32]| {
        let (kind, ciphertext) = mallory
            .outbound(&alice_ik, fb)
            .unwrap()
            .encrypt(b"x")
            .unwrap()
            .to_parts();
        OlmCiphertext::from_parts(kind, &ciphertext).unwrap()
    };
    let mut account = alice
        .inner
        .db_core(|s| Ok(OlmAccount::from_pickle(&s.olm_account()?)?))
        .await
        .unwrap();
    assert!(account.inbound(&ct(&fb0)).is_err(), "expired fallback key still works");
    assert!(
        account.inbound(&ct(&fb1)).is_ok(),
        "previous fallback key must still work"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_primary_is_replaced_with_the_recovery_phrase() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, bob) = alice_two_devices_and_bob(&dirs).await;
    let phrase = laptop.recovery_phrase().await.unwrap();
    assert!(matches!(phone.recovery_phrase().await, Err(CoreError::NotPrimary)));
    // A phrase of another account is refused.
    let other = AccountKey::generate().to_phrase();
    assert!(matches!(
        phone.promote_to_primary(&other).await,
        Err(CoreError::WrongAccount)
    ));

    // The laptop is lost: the phone takes over and revokes it.
    drop(laptop);
    phone.promote_to_primary(&phrase).await.unwrap();
    assert!(phone.is_primary());
    phone.revoke_device("laptop").await.unwrap();
    pump(&[&phone, &bob]).await;
    assert_eq!(bob.contacts().await.unwrap()[0].devices.len(), 1);
    bob.send("alice", "phone only").await.unwrap();
    assert_eq!(texts(&pump(&[&phone, &bob]).await), ["phone only"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn account_is_restored_on_a_new_device_from_the_phrase() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob) = (
        reachable(dirs[0].path(), "alice").await,
        reachable(dirs[1].path(), "bob").await,
    );
    bob.add_contact(&alice.invite().await.unwrap(), "alice").await.unwrap();
    pump(&[&alice, &bob]).await;
    let phrase = alice.recovery_phrase().await.unwrap();
    let safety = bob.safety_number("alice").await.unwrap();
    drop(alice); // every device lost

    let dir = dirs[2].path();
    Core::init_recovered(
        dir,
        &DbSecret::passphrase("pw"),
        "alice-new",
        &phrase,
        KdfParams::INSECURE_TEST_ONLY,
    )
    .unwrap();
    let restored = Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(TcpTransport::new("127.0.0.1:0", None)),
        mode: Mode::Mobile,
    })
    .unwrap()
    .0;
    restored.add_relay("relay.invalid:new").await.unwrap();
    assert!(restored.is_primary());

    // Bob re-adds Alice from her new invite: same contact, same safety number,
    // the lost device is dropped (the new list outranks the old one).
    assert_eq!(
        bob.add_contact(&restored.invite().await.unwrap(), "whoever")
            .await
            .unwrap(),
        "alice"
    );
    let r = pump(&[&restored, &bob]).await;
    assert!(r.iter().all(accepted));
    let c = &bob.contacts().await.unwrap()[0];
    assert_eq!((c.name.as_str(), c.devices.len()), ("alice", 1));
    assert_eq!(bob.safety_number("alice").await.unwrap(), safety);
    bob.send("alice", "welcome back").await.unwrap();
    assert_eq!(texts(&pump(&[&restored, &bob]).await), ["welcome back"]);
}

mod files;
mod rules;
