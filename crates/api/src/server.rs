//! Serves [`Profiles`] (the main account and its personas) to every client
//! of the daemon's endpoint.

use crate::ipc::{BoxConn, Listener};
use crate::local::lagged;
use crate::wire::{self, ClientFrame, PROTOCOL_VERSION, Reply, ServerFrame};
use crate::{ApiError, Profiles, Tagged};
use std::io;
use std::sync::Arc;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, mpsc};

/// Frames waiting for a slow client. When full, its events back up into the
/// broadcast channel and the oldest are eventually dropped (with a warning).
const OUTBOX: usize = 256;

/// Accepts clients until the listener fails; each is served on its own task.
pub async fn serve(mut listener: Listener, profiles: Arc<Profiles>) -> io::Result<()> {
    loop {
        let conn = listener.accept().await?;
        let profiles = profiles.clone();
        tokio::spawn(async move {
            match handle(conn, profiles).await {
                Ok(()) => tracing::debug!("client disconnected"),
                Err(e) => tracing::debug!("client dropped: {e}"),
            }
        });
    }
}

async fn handle(conn: BoxConn, profiles: Arc<Profiles>) -> io::Result<()> {
    // Subscribe first, so nothing between `net_status` and the first event is lost.
    let mut events = profiles.subscribe();
    let (r, mut w) = tokio::io::split(conn);
    let (tx, mut rx) = mpsc::channel::<ServerFrame>(OUTBOX);

    let writer = tokio::spawn(async move {
        while let Some(f) = rx.recv().await {
            w.write_all(&wire::encode(&f)?).await?;
        }
        w.shutdown().await
    });
    let hello = ServerFrame::Hello {
        version: PROTOCOL_VERSION,
        app: format!("sealtor {}", env!("CARGO_PKG_VERSION")),
    };
    if tx.send(hello).await.is_err() {
        return writer.await.map_err(io::Error::other)?;
    }
    let forward = {
        let tx = tx.clone();
        tokio::spawn(async move {
            loop {
                let ev = match events.recv().await {
                    Ok(ev) => ev,
                    Err(broadcast::error::RecvError::Lagged(n)) => Tagged {
                        persona: None,
                        event: lagged(n),
                    },
                    Err(broadcast::error::RecvError::Closed) => break,
                };
                if tx.send(ServerFrame::Event(ev)).await.is_err() {
                    break;
                }
            }
        })
    };

    let mut reader = BufReader::new(r);
    let mut line = Vec::new();
    let res = loop {
        match wire::read_line(&mut reader, &mut line).await {
            Ok(true) => {}
            Ok(false) => break Ok(()),
            Err(e) => break Err(e),
        }
        let frame: ClientFrame = match serde_json::from_slice(&line) {
            Ok(f) => f,
            Err(e) => {
                let id = serde_json::from_slice::<serde_json::Value>(&line)
                    .ok()
                    .and_then(|v| v.get("id")?.as_u64())
                    .unwrap_or(0);
                let err = Err(ApiError::new(format!("bad request: {e}")));
                if tx.send(ServerFrame::Reply(Reply::new(id, err))).await.is_err() {
                    break Ok(());
                }
                continue;
            }
        };
        let (profiles, tx) = (profiles.clone(), tx.clone());
        tokio::spawn(async move {
            let res = wire::dispatch_to(profiles.as_ref(), frame.persona, frame.req).await;
            let _ = tx.send(ServerFrame::Reply(Reply::new(frame.id, res))).await;
        });
    };
    forward.abort();
    drop(tx);
    // Requests still running hold senders; the writer ends after their replies.
    let _ = writer.await;
    res
}
