//! Personas follow the user's devices (docs/GROUPS.md §3): one account on a
//! laptop and a phone, each running `Profiles` as the daemon does.

use sealtor_api::{Accounts, Local, Profiles};
use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_transport::{TcpTransport, Transport};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

async fn device(dir: &Path, name: &str) -> (Arc<Local>, Arc<Profiles>) {
    Core::init_with_kdf(dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
    let transport: Arc<dyn Transport> = Arc::new(TcpTransport::new("127.0.0.1:0", None));
    let (core, events) = Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: transport.clone(),
        mode: Mode::Full,
    })
    .unwrap();
    let local = Local::new(Arc::new(core), events);
    let profiles = Profiles::open(local.clone(), transport).await.unwrap();
    (local, profiles)
}

async fn start_relay() -> String {
    let listener = TcpTransport::new("127.0.0.1:0", None).listen(&[0; 32]).await.unwrap();
    let addr = listener.public_address();
    tokio::spawn(sealtor_relay::serve(
        listener,
        sealtor_relay::new_store(Default::default()),
    ));
    addr
}

/// Polls `cond` for up to `secs`, nudging every persona to fetch its mail
/// (personas otherwise fetch only every 1–3 minutes).
async fn eventually<F, Fut>(what: &str, secs: u64, devices: &[&Arc<Profiles>], cond: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..secs {
        if cond().await {
            return;
        }
        for d in devices {
            for p in d.personas().await.unwrap() {
                if let Ok(l) = d.local(Some(&p.id)) {
                    let _ = l.core().fetch_once(Duration::from_secs(5)).await;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    panic!("timed out waiting until {what}");
}

fn account(p: &Profiles, persona: &str) -> String {
    p.local(Some(persona)).unwrap().core().account_id_hex()
}

#[tokio::test(flavor = "multi_thread")]
async fn personas_follow_the_users_devices() {
    let relay = start_relay().await;
    let (dl, dp) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (laptop, lprof) = device(dl.path(), "laptop").await;
    let (phone, pprof) = device(dp.path(), "phone").await;
    for (l, p) in [(&laptop, &lprof), (&phone, &pprof)] {
        l.core().start().await.unwrap();
        l.core().add_relay(&relay).await.unwrap();
        p.start_personas().await;
    }

    // Made before the phone joins: the phone asks for it once linked.
    let early = lprof.create_persona("early", None).await.unwrap();

    let mut prx = phone.events();
    let code = phone.core().link_code().await.unwrap();
    laptop.core().link_device(&code).await.unwrap();
    tokio::time::timeout(Duration::from_secs(15), async {
        while !matches!(
            prx.recv().await,
            Some(sealtor_api::AppEvent::Core(Event::Linked { .. }))
        ) {}
    })
    .await
    .expect("the phone joins the account");

    // Made afterwards: announced to the phone right away.
    let late = lprof.create_persona("late", None).await.unwrap();

    for p in [&early, &late] {
        let id = p.id.clone();
        let (lprof2, pprof2) = (lprof.clone(), pprof.clone());
        eventually(
            &format!("the phone's copy of {} is linked", p.label),
            120,
            &[&lprof, &pprof],
            move || {
                let (l, ph, id) = (lprof2.clone(), pprof2.clone(), id.clone());
                async move { ph.local(Some(&id)).is_ok_and(|_| account(&ph, &id) == account(&l, &id)) }
            },
        )
        .await;
    }
    let labels = |p: &Arc<Profiles>| {
        let p = p.clone();
        async move {
            let mut l: Vec<String> = p.personas().await.unwrap().into_iter().map(|p| p.label).collect();
            l.sort();
            l
        }
    };
    assert_eq!(labels(&pprof).await, ["early", "late"]);
    // The phone's copy is a second device of the same persona account.
    let phone_late = pprof.local(Some(&late.id)).unwrap();
    assert!(!phone_late.core().is_primary());
    assert_eq!(phone_late.core().device_name(), "device");
    // Nothing may hold a persona while it is deleted.
    drop(phone_late);

    // Deleted on the phone: gone on the laptop too.
    pprof.delete_persona("late").await.unwrap();
    let lprof2 = lprof.clone();
    eventually("the laptop deletes it too", 30, &[], move || {
        let l = lprof2.clone();
        async move { l.personas().await.unwrap().iter().all(|p| p.label != "late") }
    })
    .await;
    assert!(lprof.local(Some(&late.id)).is_err());
    assert!(!dl.path().join("personas").join(&late.id).exists());
    assert_eq!(labels(&lprof).await, ["early"]);
}
