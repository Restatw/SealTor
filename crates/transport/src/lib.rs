//! Transport abstraction.
//!
//! The rest of the code never talks to TCP or Tor directly. Implementations:
//! - [`TcpTransport`]: plain TCP, for development and tests.
//! - `ArtiTransport` (feature `tor`): onion services via Arti.
//!
//! An [`Address`] is an opaque string: `host:port` for TCP, `xxxx.onion:port` for Tor.

#[cfg(feature = "tor")]
pub mod arti;
pub mod quic;

use async_trait::async_trait;
use std::io;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};

pub type Address = String;

/// 32-byte seed of the service identity. For Tor it determines the fixed
/// `.onion` address; TCP ignores it. Owned by the caller (core keeps it in the
/// encrypted database), never by the transport.
pub type ServiceKey = [u8; 32];

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub type BoxStream = Box<dyn Stream>;

/// Which connections may share a Tor circuit. Connections in different lanes
/// never do, so the relay (or onion service) at the other end cannot tell that
/// they come from the same client. Without lanes, every connection to one relay
/// would ride the same circuit, and the relay could link "the owner of mailbox
/// X" to "whoever deposits into mailbox Y".
///
/// Lanes are derived from what a connection is for (see [`Lane::new`]); the
/// same purpose gives the same lane, so its circuit is reused. TCP ignores them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lane([u8; 32]);

impl Lane {
    /// A lane for `purpose` and its distinguishing parts (e.g. a relay address
    /// and a mailbox id). Different inputs give different lanes.
    pub fn new(purpose: &str, parts: &[&[u8]]) -> Self {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(b"sealtor-lane-v1");
        for p in std::iter::once(purpose.as_bytes()).chain(parts.iter().copied()) {
            h.update((p.len() as u64).to_be_bytes());
            h.update(p);
        }
        Lane(h.finalize().into())
    }
}

/// How a published service is doing, as its transport sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceHealth {
    /// One word: `starting`, `running`, `degraded`, `unreachable`,
    /// `recovering`, `broken` or `stopped`.
    pub state: &'static str,
    /// Others can probably reach it.
    pub reachable: bool,
    /// What is wrong, if the transport knows.
    pub problem: Option<String>,
}

#[async_trait]
pub trait Listener: Send + Sync {
    /// Waits for the next inbound connection.
    async fn accept(&self) -> io::Result<BoxStream>;
    /// Address other peers should use to reach this listener.
    fn public_address(&self) -> Address;
    /// The service's state, where the transport can tell (onion services).
    fn health(&self) -> Option<ServiceHealth> {
        None
    }
}

#[async_trait]
pub trait Transport: Send + Sync {
    /// Starts accepting inbound connections (for Tor: publishes the onion service
    /// whose identity is derived from `key`). Dropping the listener stops it.
    async fn listen(&self, key: &ServiceKey) -> io::Result<Box<dyn Listener>>;
    /// Connects to `addr`. Connections in different [`Lane`]s never share a circuit.
    async fn connect(&self, addr: &Address, lane: Lane) -> io::Result<BoxStream>;
}

/// Plain TCP. NOT anonymous — development and tests only.
pub struct TcpTransport {
    bind: String,
    /// Address advertised to peers (e.g. the docker service name). Defaults to the bound address.
    advertise: Option<String>,
}

impl TcpTransport {
    pub fn new(bind: impl Into<String>, advertise: Option<String>) -> Self {
        Self {
            bind: bind.into(),
            advertise,
        }
    }
}

struct TcpListenerWrap {
    inner: TcpListener,
    public: Address,
}

#[async_trait]
impl Listener for TcpListenerWrap {
    async fn accept(&self) -> io::Result<BoxStream> {
        let (s, _peer) = self.inner.accept().await?;
        s.set_nodelay(true)?;
        Ok(Box::new(s))
    }
    fn public_address(&self) -> Address {
        self.public.clone()
    }
}

#[async_trait]
impl Transport for TcpTransport {
    async fn listen(&self, _key: &ServiceKey) -> io::Result<Box<dyn Listener>> {
        let inner = TcpListener::bind(&self.bind).await?;
        let public = match &self.advertise {
            Some(a) => a.clone(),
            None => inner.local_addr()?.to_string(),
        };
        Ok(Box::new(TcpListenerWrap { inner, public }))
    }

    async fn connect(&self, addr: &Address, _lane: Lane) -> io::Result<BoxStream> {
        let s = TcpStream::connect(addr).await?;
        s.set_nodelay(true)?;
        Ok(Box::new(s))
    }
}

/// A transport that becomes available later (e.g. while Tor bootstraps).
/// `listen`/`connect` wait until [`LazyTransport::set`] is called, which lets
/// the app unlock its database and show UI before the network is ready.
pub struct LazyTransport {
    tx: tokio::sync::watch::Sender<Option<std::sync::Arc<dyn Transport>>>,
}

impl Default for LazyTransport {
    fn default() -> Self {
        Self {
            tx: tokio::sync::watch::channel(None).0,
        }
    }
}

impl LazyTransport {
    pub fn set(&self, t: std::sync::Arc<dyn Transport>) {
        self.tx.send_replace(Some(t));
    }

    async fn get(&self) -> io::Result<std::sync::Arc<dyn Transport>> {
        let mut rx = self.tx.subscribe();
        let v = rx
            .wait_for(|v| v.is_some())
            .await
            .map_err(|_| io::Error::other("transport dropped"))?;
        Ok(v.clone().expect("checked by wait_for"))
    }
}

#[async_trait]
impl Transport for LazyTransport {
    async fn listen(&self, key: &ServiceKey) -> io::Result<Box<dyn Listener>> {
        self.get().await?.listen(key).await
    }
    async fn connect(&self, addr: &Address, lane: Lane) -> io::Result<BoxStream> {
        self.get().await?.connect(addr, lane).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn lazy_waits_for_set() {
        let lazy = std::sync::Arc::new(LazyTransport::default());
        let l2 = lazy.clone();
        let pending = tokio::spawn(async move { l2.listen(&[0; 32]).await.map(|l| l.public_address()) });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!pending.is_finished());
        lazy.set(std::sync::Arc::new(TcpTransport::new("127.0.0.1:0", None)));
        assert!(pending.await.unwrap().unwrap().starts_with("127.0.0.1:"));
    }

    #[tokio::test]
    async fn tcp_echo() {
        let t = TcpTransport::new("127.0.0.1:0", None);
        let l = t.listen(&[0; 32]).await.unwrap();
        let addr = l.public_address();
        let server = tokio::spawn(async move {
            let mut s = l.accept().await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            s.write_all(&b).await.unwrap();
        });
        let mut c = t.connect(&addr, Lane::new("test", &[])).await.unwrap();
        c.write_all(b"ping").await.unwrap();
        let mut b = [0u8; 4];
        c.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"ping");
        server.await.unwrap();
    }

    #[test]
    fn lanes_differ_by_purpose_and_parts() {
        let a = Lane::new("fetch", &[b"r.onion", &[1; 16]]);
        assert_eq!(a, Lane::new("fetch", &[b"r.onion", &[1; 16]]));
        assert_ne!(a, Lane::new("deposit", &[b"r.onion", &[1; 16]]));
        assert_ne!(a, Lane::new("fetch", &[b"r.onion", &[2; 16]]));
        // Length-prefixed: moving bytes between parts gives another lane.
        assert_ne!(Lane::new("x", &[b"ab", b"c"]), Lane::new("x", &[b"a", b"bc"]));
    }
}
