//! The daemon protocol end to end: `serve` on a real local endpoint, and
//! `RemoteClient` talking to it.

use sealtor_api::wire::{self, ClientFrame, Reply, Request, ServerFrame};
use sealtor_api::{Accounts, Api, AppEvent, Local, Profiles, RemoteClient, Tagged, ipc};
use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_transport::TcpTransport;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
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

/// Serves `local` (and its personas) for `dir` in the background.
async fn daemon(dir: &Path, local: &Arc<Local>) -> Arc<Profiles> {
    let transport = Arc::new(TcpTransport::new("127.0.0.1:0", None));
    let profiles = Profiles::open(local.clone(), transport).await.unwrap();
    let listener = ipc::Listener::bind(dir).unwrap();
    tokio::spawn(sealtor_api::serve(listener, profiles.clone()));
    profiles
}

/// The main account's events only.
fn main_events(mut rx: UnboundedReceiver<Tagged>) -> UnboundedReceiver<AppEvent> {
    let (tx, out) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Some(t) = rx.recv().await {
            if t.persona.is_none() && tx.send(t.event).is_err() {
                break;
            }
        }
    });
    out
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
async fn a_front_end_through_the_socket() {
    let (da, db) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let (alice, bob) = (open(da.path(), "alice-laptop"), open(db.path(), "bob-desktop"));
    daemon(da.path(), &alice).await;
    let (remote, rrx) = RemoteClient::connect(da.path()).await.unwrap();
    let mut rrx = main_events(rrx);
    assert!(remote.server.starts_with("sealtor "));
    let mut brx = bob.events();

    alice.core().start().await.unwrap();
    bob.core().start().await.unwrap();
    // Events reach the remote client.
    wait_for(&mut rrx, |e| matches!(e, AppEvent::Core(Event::Listening { .. }))).await;
    assert!(remote.net_status().await.unwrap().listening.is_some());
    assert_eq!(remote.info().await.unwrap().device_name, "alice-laptop");

    let stored = remote.add_contact(&bob.invite().await.unwrap(), "bob").await.unwrap();
    assert_eq!(stored, "bob");
    wait_for(&mut brx, |e| {
        matches!(e, AppEvent::Core(Event::ContactAutoAdded { .. }))
    })
    .await;
    assert_eq!(remote.contacts().await.unwrap()[0].name, "bob");

    // Bob → alice arrives as an event on the socket.
    let from_alice = bob.contacts().await.unwrap()[0].name.clone();
    bob.send(&from_alice, "hi alice").await.unwrap();
    let ev = wait_for(&mut rrx, |e| matches!(e, AppEvent::Core(Event::MessageReceived { .. }))).await;
    let AppEvent::Core(Event::MessageReceived { body, .. }) = ev else {
        unreachable!()
    };
    assert_eq!(body, "hi alice");

    // Alice → bob through the socket, files included (bytes survive base64).
    remote.send("bob", "hi bob").await.unwrap();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 7) as u8).collect();
    let f = remote.send_file("bob", "blob.bin", data.clone()).await.unwrap();
    wait_for(&mut brx, |e| {
        matches!(e, AppEvent::Core(Event::FileComplete { ok: true, .. }))
    })
    .await;
    assert_eq!(bob.file_data(f.message_id).await.unwrap().data, data);
    assert_eq!(remote.file_data(f.message_id).await.unwrap().data, data);

    // Errors come back as errors, and the connection stays usable.
    let err = remote.send("nobody", "x").await.unwrap_err();
    assert!(err.message.contains("nobody"), "{err}");
    assert_eq!(remote.relays().await.unwrap(), Vec::<String>::new());

    // Several clients at once.
    let (second, _) = RemoteClient::connect(da.path()).await.unwrap();
    assert_eq!(second.contacts().await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn personas_through_the_daemon() {
    let d = tempfile::tempdir().unwrap();
    let main = open(d.path(), "laptop");
    daemon(d.path(), &main).await;
    let (remote, _rx) = RemoteClient::connect(d.path()).await.unwrap();
    assert!(remote.personas().await.unwrap().is_empty());

    let club = remote.create_persona("club", None).await.unwrap();
    assert_eq!(remote.personas().await.unwrap(), vec![club.clone()]);
    assert!(remote.create_persona("club", None).await.is_err());

    // By label or by id, on the same connection.
    let by_label = remote.account(Some("club")).unwrap();
    let by_id = remote.account(Some(&club.id)).unwrap();
    let info = by_label.info().await.unwrap();
    assert_eq!(info.device_name, "device");
    assert_ne!(info.account_id, remote.info().await.unwrap().account_id);
    assert_eq!(by_id.info().await.unwrap().account_id, info.account_id);
    assert!(remote.account(Some("nobody")).unwrap().info().await.is_err());

    // Persona management belongs to the main account.
    let persona_remote = RemoteClient::connect(d.path()).await.unwrap().0;
    let as_persona = persona_remote.account(Some("club")).unwrap();
    assert!(as_persona.contacts().await.unwrap().is_empty());

    // A persona with relays of its own (here: none) does not take the main account's.
    let own = remote.create_persona("own", Some(vec![])).await.unwrap();
    assert!(
        remote
            .account(Some(&own.id))
            .unwrap()
            .relays()
            .await
            .unwrap()
            .is_empty()
    );
    remote.delete_persona("own").await.unwrap();

    assert_eq!(remote.delete_persona("club").await.unwrap(), club);
    assert!(remote.personas().await.unwrap().is_empty());
    assert!(by_label.info().await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn one_daemon_per_data_dir() {
    let d = tempfile::tempdir().unwrap();
    let local = open(d.path(), "x");
    assert!(ipc::no_daemon(&ipc::connect(d.path()).await.err().unwrap()));
    daemon(d.path(), &local).await;
    let second = ipc::Listener::bind(d.path()).err().unwrap();
    assert_eq!(second.kind(), std::io::ErrorKind::AddrInUse);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn socket_is_private_and_stale_ones_are_replaced() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let path = d.path().join("sealtor.sock");
    // A socket file left behind by a crashed daemon.
    drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
    let listener = ipc::Listener::bind(d.path()).unwrap();
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    drop(listener);
    assert!(!path.exists(), "removed on shutdown");
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_protocol() {
    let d = tempfile::tempdir().unwrap();
    let local = open(d.path(), "raw");
    daemon(d.path(), &local).await;
    let conn = ipc::connect(d.path()).await.unwrap();
    let (r, mut w) = tokio::io::split(conn);
    let mut r = BufReader::new(r);
    let mut line = Vec::new();

    assert!(wire::read_line(&mut r, &mut line).await.unwrap());
    let hello: ServerFrame = serde_json::from_slice(&line).unwrap();
    assert!(matches!(hello, ServerFrame::Hello { version: 2, .. }));

    // Plain JSON, as any language would write it.
    w.write_all(b"{\"id\":7,\"req\":\"info\"}\n").await.unwrap();
    w.write_all(b"{\"id\":8,\"req\":{\"nope\":{}}}\n").await.unwrap();
    w.write_all(b"not json\n").await.unwrap();
    w.write_all(b"{\"id\":9,\"persona\":\"x\",\"req\":\"personas\"}\n")
        .await
        .unwrap();
    let mut replies = Vec::new();
    while replies.len() < 4 {
        assert!(wire::read_line(&mut r, &mut line).await.unwrap());
        if let ServerFrame::Reply(rep) = serde_json::from_slice(&line).unwrap() {
            replies.push(rep);
        }
    }
    replies.sort_by_key(|r| r.id);
    assert_eq!(replies[0].id, 0);
    assert!(replies[0].err.as_deref().unwrap().starts_with("bad request"));
    assert_eq!(replies[1].id, 7);
    assert_eq!(replies[1].ok["device_name"], "raw");
    assert_eq!(replies[2].id, 8);
    assert!(replies[2].err.is_some());
    assert_eq!(replies[3].id, 9);
    assert_eq!(replies[3].err.as_deref(), Some("only the main account has personas"));
}

#[test]
fn frames_round_trip() {
    let reqs = [
        Request::Info,
        Request::SendFile {
            contact: "bob".into(),
            name: "a.txt".into(),
            data: vec![0, 1, 2, 255],
        },
        Request::FetchOnce { timeout_secs: 60 },
        Request::SetFast { option: None, on: true },
        Request::SetContactFast {
            contact: "bob".into(),
            option: sealtor_api::FastOption::Lan,
            value: sealtor_api::FastOverride::Off,
        },
    ];
    for req in reqs {
        let line = wire::encode(&ClientFrame {
            id: 3,
            persona: None,
            req: req.clone(),
        })
        .unwrap();
        assert_eq!(line.last(), Some(&b'\n'));
        let back: ClientFrame = serde_json::from_slice(&line).unwrap();
        assert_eq!(back.req, req);
    }
    assert_eq!(
        serde_json::to_string(&Request::Send {
            contact: "bob".into(),
            text: "hi".into()
        })
        .unwrap(),
        r#"{"send":{"contact":"bob","text":"hi"}}"#
    );
    let ev = ServerFrame::Event(Tagged {
        persona: None,
        event: AppEvent::Core(Event::Warning("w".into())),
    });
    assert_eq!(
        serde_json::to_string(&ev).unwrap(),
        r#"{"event":{"event":{"core":{"warning":"w"}}}}"#
    );
    let ev = ServerFrame::Event(Tagged {
        persona: Some("ab".into()),
        event: AppEvent::Started,
    });
    assert_eq!(
        serde_json::to_string(&ev).unwrap(),
        r#"{"event":{"persona":"ab","event":"started"}}"#
    );
    let to_persona = ClientFrame {
        id: 4,
        persona: Some("club".into()),
        req: Request::Contacts,
    };
    assert_eq!(
        serde_json::to_string(&to_persona).unwrap(),
        r#"{"id":4,"persona":"club","req":"contacts"}"#
    );
    assert_eq!(
        serde_json::to_string(&Request::SetFast {
            option: Some(sealtor_api::FastOption::Lan),
            on: false
        })
        .unwrap(),
        r#"{"set_fast":{"option":"lan","on":false}}"#
    );
    let unit = Reply::new(1, Ok(serde_json::Value::Null));
    assert_eq!(serde_json::to_string(&unit).unwrap(), r#"{"id":1}"#);
}

#[tokio::test]
async fn overlong_lines_are_refused() {
    let mut big = vec![b'x'; wire::MAX_LINE + 10];
    big.push(b'\n');
    let mut r = BufReader::new(&big[..]);
    let mut line = Vec::new();
    let e = wire::read_line(&mut r, &mut line).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
}
