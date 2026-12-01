//! One crafted message per refusal rule of `e2ee::open` (docs/PROTOCOL.md §4):
//! each must be refused, and for the right reason. A rule that no test can
//! reach is listed at the bottom with why it is unreachable.

use super::*;
use crate::payload::{ContactSync, Link};
use sealtor_crypto::OlmSession;

pub(super) fn payload(from: &Core, content: Content) -> Payload {
    Payload {
        message_id: Uuid::new_v4(),
        sender_account: from.inner.me().account_id,
        counter: 1,
        sent_at_ms: 1,
        hlc: 1,
        intro: None,
        content,
    }
}

async fn intro(c: &Core) -> Intro {
    let (bundle, list, routes) = {
        let s = c.inner.db.lock().unwrap();
        (
            c.inner.me().bundle.clone(),
            own_list(&s).unwrap(),
            current_routes(&s).unwrap(),
        )
    };
    Intro {
        bundle,
        list,
        token: None,
        routes,
    }
}

fn account_key(c: &Core) -> AccountKey {
    let li = c.inner.db.lock().unwrap().local_identity().unwrap().unwrap();
    AccountKey::from_bytes(&li.account_secret).unwrap()
}

fn device_key(c: &Core) -> DeviceKey {
    let li = c.inner.db.lock().unwrap().local_identity().unwrap().unwrap();
    DeviceKey::from_bytes(&li.device_secret).unwrap()
}

/// Encrypts `bytes` from `from` to `to` (on `from`'s session with `to`, else a
/// new one to `to`'s identity key and `fallback`), lets `tweak` edit the
/// header, and opens it on `to`.
async fn raw_bytes(
    from: &Core,
    to: &Core,
    bytes: Vec<u8>,
    message_id: Uuid,
    fallback: Option<[u8; 32]>,
    tweak: impl FnOnce(&mut Sealed),
) -> Opening {
    let (to_dev, to_bundle) = (to.inner.me().device_id, to.inner.me().bundle.clone());
    let (kind, ciphertext) = from
        .inner
        .db_core(move |s| {
            let mut session = match s.olm_sessions(&to_dev)?.into_iter().next() {
                Some((_, p)) => OlmSession::from_pickle(&p)?,
                None => OlmAccount::from_pickle(&s.olm_account()?)?
                    .outbound(&to_bundle.olm_identity, &fallback.unwrap_or(to_bundle.olm_fallback))?,
            };
            let ct = session.encrypt(&bytes)?.to_parts();
            if s.contact_device(&to_dev)?.is_some() {
                s.save_olm_session(&to_dev, &session.session_id(), &session.to_pickle()?, 1)?;
            }
            Ok(ct)
        })
        .await
        .unwrap();
    let mut sealed = Sealed {
        message_id,
        sender_device: from.inner.me().device_id,
        recipient_device: to_dev,
        kind,
        ciphertext,
    };
    tweak(&mut sealed);
    let ti = to.inner.clone();
    to.inner
        .db_core(move |s| s.atomic(|s| open(s, &ti, &sealed, 2)))
        .await
        .unwrap()
}

pub(super) async fn raw(from: &Core, to: &Core, p: &Payload) -> Opening {
    raw_bytes(from, to, postcard::to_stdvec(p).unwrap(), p.message_id, None, |_| {}).await
}

#[track_caller]
pub(super) fn refused(r: &Opening, why: &str) {
    match r {
        Err(got) => assert!(got.contains(why), "refused for {got:?}, expected {why:?}"),
        Ok(_) => panic!("accepted, expected refusal: {why:?}"),
    }
}

/// Alice and Bob are contacts; Mallory is a stranger with her own account.
pub(super) async fn trio(dirs: &[tempfile::TempDir]) -> (Core, Core, Core) {
    let (alice, bob, mallory) = (
        reachable(dirs[0].path(), "alice").await,
        reachable(dirs[1].path(), "bob").await,
        reachable(dirs[2].path(), "mallory").await,
    );
    bob.add_contact(&alice.invite().await.unwrap(), "alice").await.unwrap();
    assert!(pump(&[&alice, &bob]).await.iter().all(accepted));
    (alice, bob, mallory)
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_a_known_contact_device() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob, mallory) = trio(&dirs).await;
    let text = || payload(&bob, Content::Text("hi".into()));

    let p = text();
    let r = raw_bytes(
        &bob,
        &alice,
        postcard::to_stdvec(&p).unwrap(),
        p.message_id,
        None,
        |s| s.recipient_device = [9; 16],
    )
    .await;
    refused(&r, "not addressed to this device");

    let r = raw_bytes(&bob, &alice, b"not a payload".to_vec(), Uuid::new_v4(), None, |_| {}).await;
    refused(&r, "malformed payload");

    let p = text();
    let r = raw_bytes(
        &bob,
        &alice,
        postcard::to_stdvec(&p).unwrap(),
        Uuid::new_v4(),
        None,
        |_| {},
    )
    .await;
    refused(&r, "header does not match payload");

    let p = text();
    let r = raw_bytes(
        &bob,
        &alice,
        postcard::to_stdvec(&p).unwrap(),
        p.message_id,
        None,
        |s| s.kind = 9,
    )
    .await;
    refused(&r, "malformed ciphertext");

    // Introductions are checked even from a known device.
    let mut p = text();
    let mut i = intro(&bob).await;
    i.bundle.signature[0] ^= 1;
    p.intro = Some(i);
    refused(&raw(&bob, &alice, &p).await, "invalid device bundle");

    let mut p = text();
    p.intro = Some(intro(&bob).await);
    p.sender_account = mallory.inner.me().account_id;
    refused(&raw(&bob, &alice, &p).await, "bundle belongs to another account");

    let mut p = text();
    let mut i = intro(&bob).await;
    i.list = DeviceList::issue(&account_key(&bob), 99, vec![DeviceKey::generate().public()]);
    p.intro = Some(i);
    refused(
        &raw(&bob, &alice, &p).await,
        "device is not on its account's device list",
    );

    // Content a contact may not send.
    let link = Link {
        token: [0; 16],
        cert: bob.inner.me().cert.clone(),
        list: intro(&bob).await.list,
        devices: vec![],
    };
    refused(
        &raw(&bob, &alice, &payload(&bob, Content::Link(link))).await,
        "unexpected link message",
    );
    let foreign = DeviceList::issue(&account_key(&mallory), 5, vec![mallory.inner.me().cert.device_pub]);
    refused(
        &raw(&bob, &alice, &payload(&bob, Content::DeviceList(foreign))).await,
        "invalid device list",
    );
    let sync = ContactSync {
        account: mallory.inner.me().account_id,
        name: "x".into(),
        verified: true,
        list: None,
        devices: vec![],
    };
    refused(
        &raw(&bob, &alice, &payload(&bob, Content::Contact(sync))).await,
        "sync message from another account",
    );

    // A message id is bound to its first sender.
    let p = text();
    assert!(accepted(&raw(&bob, &alice, &p).await));
    let mut q = payload(&mallory, Content::Text("hi".into()));
    q.message_id = p.message_id;
    refused(&raw(&mallory, &alice, &q).await, "message id already used");

    // Nothing above reached the conversation except the one valid message.
    assert_eq!(alice.history("bob", 10).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_unknown_devices() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (alice, bob, mallory) = trio(&dirs).await;

    refused(
        &raw(&mallory, &alice, &payload(&mallory, Content::Text("hi".into()))).await,
        "unknown sender",
    );

    let p = payload(&mallory, Content::Text("hi".into()));
    let r = raw_bytes(
        &mallory,
        &alice,
        postcard::to_stdvec(&p).unwrap(),
        p.message_id,
        Some([7; 32]),
        |_| {},
    )
    .await;
    refused(&r, "cannot decrypt");

    // A normal (non-session-opening) message from a device Alice does not know.
    let p = payload(&bob, Content::Text("hi".into()));
    let mallory_dev = mallory.inner.me().device_id;
    let r = raw_bytes(
        &bob,
        &alice,
        postcard::to_stdvec(&p).unwrap(),
        p.message_id,
        None,
        |s| s.sender_device = mallory_dev,
    )
    .await;
    refused(&r, "no session with this sender");

    // A bundle Mallory signed for Olm keys she does not hold.
    let mallory_acct = account_key(&mallory);
    let (_, other_ik, other_fb) = OlmAccount::generate();
    let mut p = payload(&mallory, Content::Routes(intro(&mallory).await.routes));
    let mut i = intro(&mallory).await;
    i.bundle = DeviceBundle::issue(
        &device_key(&mallory),
        mallory.inner.me().cert.clone(),
        other_ik,
        other_fb,
    );
    i.list = DeviceList::issue(&mallory_acct, 1, vec![mallory.inner.me().cert.device_pub]);
    i.token = Some([1; 16]);
    p.intro = Some(i);
    refused(
        &raw(&mallory, &alice, &p).await,
        "identity key does not match the bundle",
    );

    // Bob's account key signs Mallory's device in, but only on a list that is
    // not newer than the one Alice has: refused. A newer list: accepted (that
    // is how real new devices join).
    let bob_acct = account_key(&bob);
    let cert = DeviceCert::issue(&bob_acct, mallory.inner.me().cert.device_pub, "bob-tablet", 1);
    let bundle = DeviceBundle::issue(
        &device_key(&mallory),
        cert,
        mallory.inner.me().bundle.olm_identity,
        mallory.inner.me().bundle.olm_fallback,
    );
    let devices = vec![bob.inner.me().cert.device_pub, mallory.inner.me().cert.device_pub];
    let as_bob_device = |version| {
        let mut p = payload(&bob, Content::Text("new device".into()));
        p.intro = Some(Intro {
            bundle: bundle.clone(),
            list: DeviceList::issue(&bob_acct, version, devices.clone()),
            token: None,
            routes: Routes {
                version: 1,
                address: None,
                mailboxes: vec![],
            },
        });
        p
    };
    let stored = alice.contacts().await.unwrap()[0].device_list_version;
    refused(
        &raw(&mallory, &alice, &as_bob_device(stored)).await,
        "device is not on its account's device list",
    );
    assert!(accepted(&raw(&mallory, &alice, &as_bob_device(stored + 1)).await));
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_own_devices() {
    let dirs: Vec<_> = (0..3).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, phone, _bob) = alice_two_devices_and_bob(&dirs).await;
    refused(
        &raw(&phone, &laptop, &payload(&phone, Content::Text("hi".into()))).await,
        "plain text from an own device",
    );
    let sync = ContactSync {
        account: laptop.inner.me().account_id,
        name: "me".into(),
        verified: true,
        list: None,
        devices: vec![],
    };
    refused(
        &raw(&phone, &laptop, &payload(&phone, Content::Contact(sync))).await,
        "sync of our own account",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rules_for_linking() {
    let dirs: Vec<_> = (0..5).map(|_| tempfile::tempdir().unwrap()).collect();
    let (laptop, mallory) = (
        reachable(dirs[0].path(), "laptop").await,
        reachable(dirs[1].path(), "mallory").await,
    );
    let tablet = reachable(dirs[2].path(), "tablet").await;
    let token = LinkRequest::decode(&tablet.link_code().await.unwrap()).unwrap().token;
    let acct = account_key(&laptop);
    let tablet_pub = tablet.inner.me().cert.device_pub;
    let good_list = DeviceList::issue(&acct, 2, vec![laptop.inner.me().cert.device_pub, tablet_pub]);
    let link = |cert: DeviceCert, list: DeviceList| Link {
        token,
        cert,
        list,
        devices: vec![],
    };
    let with_intro = |content: Content| {
        let laptop = &laptop;
        async move {
            let mut p = payload(laptop, content);
            p.intro = Some(intro(laptop).await);
            p
        }
    };
    let good_cert = DeviceCert::issue(&acct, tablet_pub, "tablet", 1);

    let bare = payload(&laptop, Content::Link(link(good_cert.clone(), good_list.clone())));
    refused(&raw(&laptop, &tablet, &bare).await, "link without introduction");

    let other = DeviceCert::issue(&acct, DeviceKey::generate().public(), "tablet", 1);
    let p = with_intro(Content::Link(link(other, good_list.clone()))).await;
    refused(&raw(&laptop, &tablet, &p).await, "cert is not for this device");

    let foreign = DeviceCert::issue(&account_key(&mallory), tablet_pub, "tablet", 1);
    let p = with_intro(Content::Link(link(foreign, good_list.clone()))).await;
    refused(
        &raw(&laptop, &tablet, &p).await,
        "cert is not from the sender's account",
    );

    let without_tablet = DeviceList::issue(&acct, 2, vec![laptop.inner.me().cert.device_pub]);
    let p = with_intro(Content::Link(link(good_cert.clone(), without_tablet))).await;
    refused(&raw(&laptop, &tablet, &p).await, "invalid device list");

    // Mallory claims to be the laptop (its intro), with her own Olm keys.
    let p = with_intro(Content::Link(link(good_cert.clone(), good_list.clone()))).await;
    let laptop_dev = laptop.inner.me().device_id;
    let r = raw_bytes(
        &mallory,
        &tablet,
        postcard::to_stdvec(&p).unwrap(),
        p.message_id,
        None,
        |s| s.sender_device = laptop_dev,
    )
    .await;
    refused(&r, "identity key does not match the bundle");

    let mut wrong_token = link(good_cert.clone(), good_list.clone());
    wrong_token.token = [3; 16];
    let p = with_intro(Content::Link(wrong_token)).await;
    refused(&raw(&laptop, &tablet, &p).await, "no matching link request");

    // A device that already has contacts cannot be linked away from them.
    let busy = reachable(dirs[3].path(), "busy").await;
    let busy_token = LinkRequest::decode(&busy.link_code().await.unwrap()).unwrap().token;
    let friend = reachable(dirs[4].path(), "friend").await;
    friend.add_contact(&busy.invite().await.unwrap(), "busy").await.unwrap();
    pump(&[&busy, &friend]).await;
    let busy_pub = busy.inner.me().cert.device_pub;
    let p = with_intro(Content::Link(Link {
        token: busy_token,
        cert: DeviceCert::issue(&acct, busy_pub, "busy", 1),
        list: DeviceList::issue(&acct, 2, vec![laptop.inner.me().cert.device_pub, busy_pub]),
        devices: vec![],
    }))
    .await;
    refused(&raw(&laptop, &busy, &p).await, "this device already has contacts");

    // The real thing still works after all of that.
    let p = with_intro(Content::Link(link(good_cert, good_list))).await;
    assert!(accepted(&raw(&laptop, &tablet, &p).await));
    assert_eq!(tablet.account_id_hex(), laptop.account_id_hex());
}

// Rules no test reaches, by construction (kept as defense in depth):
// - "introduction does not match the known device": the intro's device id must
//   equal the sender's (checked first), and ids are the public key's first 16
//   bytes, so a different key would need a 128-bit prefix collision.
// - "device was removed from its account": applying a list deletes the devices
//   it drops, so a removed device is unknown afterwards ("no session").
// - "unknown device for this contact": same prefix argument for account keys;
//   only reachable for a contact row with neither devices nor list.
// - "own account without a device list": the self row is created on open.
// - "unexpected link message" (second check) and "sender account mismatch" (in
//   accept_link): earlier checks already return for these inputs.
