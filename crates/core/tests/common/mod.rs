//! Helpers shared by the integration tests.
#![allow(dead_code)]

use sealtor_core::{Core, CoreConfig, DbSecret, Event, KdfParams, Mode};
use sealtor_transport::{TcpTransport, Transport};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedReceiver;

pub fn make(dir: &Path, name: &str, mode: Mode) -> (Core, UnboundedReceiver<Event>) {
    make_on(dir, name, mode, "127.0.0.1:0")
}

/// Like [`make`] with a fixed listen address (stable across pause/resume, like an onion).
pub fn make_on(dir: &Path, name: &str, mode: Mode, listen: &str) -> (Core, UnboundedReceiver<Event>) {
    Core::init_with_kdf(dir, &DbSecret::passphrase("pw"), name, KdfParams::INSECURE_TEST_ONLY).unwrap();
    Core::open(CoreConfig {
        data_dir: dir.to_path_buf(),
        secret: DbSecret::passphrase("pw"),
        transport: Arc::new(TcpTransport::new(listen, None)),
        mode,
    })
    .unwrap()
}

pub async fn free_port() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().to_string()
}

pub async fn wait_for<F: Fn(&Event) -> bool>(rx: &mut UnboundedReceiver<Event>, pred: F) -> Event {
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

/// Polls `cond` until it holds (or panics after 15 s).
pub async fn eventually<F, Fut>(what: &str, cond: F)
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..150 {
        if cond().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out waiting until {what}");
}

pub async fn start_relay() -> String {
    let listener = TcpTransport::new("127.0.0.1:0", None).listen(&[0; 32]).await.unwrap();
    let addr = listener.public_address();
    tokio::spawn(sealtor_relay::serve(
        listener,
        sealtor_relay::new_store(Default::default()),
    ));
    addr
}

/// Makes `b` a contact of `a` (and vice versa, automatically) and waits for the
/// handshake to finish on both sides. Returns the name `b` stored `a` under.
pub async fn connect(a: &Core, b: &Core, brx: &mut UnboundedReceiver<Event>, a_calls_b: &str) -> String {
    a.add_contact(&b.invite().await.unwrap(), a_calls_b).await.unwrap();
    let Event::ContactAutoAdded { name } = wait_for(brx, |e| matches!(e, Event::ContactAutoAdded { .. })).await else {
        unreachable!()
    };
    name
}
