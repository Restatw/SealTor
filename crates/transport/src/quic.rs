//! QUIC over UDP for the fast path (see `docs/FAST_PATH.md`).
//!
//! Every endpoint has a one-time self-signed certificate. There are no
//! certificate authorities: each side pins the other's certificate by its
//! SHA-256 fingerprint, learned beforehand through an end-to-end encrypted
//! exchange over Tor. A client must present its own certificate, and the
//! server lets in only fingerprints it was told to expect.

use crate::BoxStream;
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// SHA-256 of a certificate (DER).
pub type Fingerprint = [u8; 32];

const ALPN: &[u8] = b"sealtor-fast/1";
const KEEP_ALIVE: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Streams a peer may have open at once (one per delivery batch / inbound handler).
const MAX_STREAMS: u32 = 16;

pub fn fingerprint(cert: &[u8]) -> Fingerprint {
    Sha256::digest(cert).into()
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn algorithms() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

fn tls_err(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

/// Accepts exactly one server certificate, by fingerprint.
#[derive(Debug)]
struct PinnedServer {
    expected: Fingerprint,
}

impl ServerCertVerifier for PinnedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if fingerprint(end_entity) == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("unexpected peer certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

/// Requires a client certificate whose fingerprint is currently allowed.
#[derive(Debug)]
struct PinnedClients {
    allowed: Arc<Mutex<HashSet<Fingerprint>>>,
}

impl ClientCertVerifier for PinnedClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        if self.allowed.lock().unwrap().contains(&fingerprint(end_entity)) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(rustls::Error::General("unexpected peer certificate".into()))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algorithms())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        algorithms().supported_schemes()
    }
}

fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(KEEP_ALIVE));
    t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("idle timeout fits")));
    t.max_concurrent_bidi_streams(MAX_STREAMS.into());
    t.max_concurrent_uni_streams(0u32.into());
    Arc::new(t)
}

/// A UDP socket that both accepts and makes QUIC connections.
pub struct QuicEndpoint {
    endpoint: quinn::Endpoint,
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
    fingerprint: Fingerprint,
    allowed: Arc<Mutex<HashSet<Fingerprint>>>,
}

impl QuicEndpoint {
    /// Binds `addr` (e.g. `0.0.0.0:0`) with a fresh certificate. Must be
    /// called inside a Tokio runtime.
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let ck = rcgen::generate_simple_self_signed(vec!["sealtor".to_owned()]).map_err(tls_err)?;
        let cert = ck.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der());
        let allowed = Arc::new(Mutex::new(HashSet::new()));

        let tls = rustls::ServerConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_err)?
            .with_client_cert_verifier(Arc::new(PinnedClients {
                allowed: allowed.clone(),
            }))
            .with_single_cert(vec![cert.clone()], PrivateKeyDer::Pkcs8(key.clone_key()))
            .map_err(tls_err)?;
        let mut tls = tls;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).map_err(tls_err)?));
        server.transport_config(transport_config());

        let endpoint = quinn::Endpoint::server(server, addr)?;
        Ok(Self {
            endpoint,
            fingerprint: fingerprint(&cert),
            cert,
            key,
            allowed,
        })
    }

    /// Our certificate's fingerprint, to hand to peers.
    pub fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.endpoint.local_addr()
    }

    /// Lets a client with this certificate connect (until [`Self::disallow`]).
    pub fn allow(&self, fp: Fingerprint) {
        self.allowed.lock().unwrap().insert(fp);
    }

    pub fn disallow(&self, fp: &Fingerprint) {
        self.allowed.lock().unwrap().remove(fp);
    }

    /// Connects to `addr`, which must present the certificate `peer`.
    pub async fn connect(&self, addr: SocketAddr, peer: Fingerprint) -> io::Result<QuicConn> {
        let mut tls = rustls::ClientConfig::builder_with_provider(provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(tls_err)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedServer { expected: peer }))
            .with_client_auth_cert(vec![self.cert.clone()], PrivateKeyDer::Pkcs8(self.key.clone_key()))
            .map_err(tls_err)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls).map_err(tls_err)?));
        client.transport_config(transport_config());
        let conn = self
            .endpoint
            .connect_with(client, addr, "sealtor")
            .map_err(tls_err)?
            .await
            .map_err(io::Error::other)?;
        Ok(QuicConn { conn, peer })
    }

    /// The next incoming connection that completed its handshake (so its
    /// certificate was allowed). `None` once the endpoint is closed.
    pub async fn accept(&self) -> Option<QuicConn> {
        loop {
            let incoming = self.endpoint.accept().await?;
            let conn = match incoming.await {
                Ok(c) => c,
                Err(e) => {
                    tracing::debug!("fast path: refused an incoming connection: {e}");
                    continue;
                }
            };
            let Some(peer) = peer_fingerprint(&conn) else {
                conn.close(0u32.into(), b"no certificate");
                continue;
            };
            return Some(QuicConn { conn, peer });
        }
    }

    /// Closes every connection and the socket.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"closing");
    }
}

fn peer_fingerprint(conn: &quinn::Connection) -> Option<Fingerprint> {
    let certs = conn.peer_identity()?.downcast::<Vec<CertificateDer<'static>>>().ok()?;
    certs.first().map(|c| fingerprint(c))
}

/// An authenticated QUIC connection. Each stream is an independent
/// [`BoxStream`], so the usual frame protocol runs unchanged on it.
#[derive(Clone)]
pub struct QuicConn {
    conn: quinn::Connection,
    peer: Fingerprint,
}

impl QuicConn {
    pub fn peer(&self) -> Fingerprint {
        self.peer
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.conn.remote_address()
    }

    pub async fn open_stream(&self) -> io::Result<BoxStream> {
        let (send, recv) = self.conn.open_bi().await.map_err(io::Error::other)?;
        Ok(Box::new(tokio::io::join(recv, send)))
    }

    /// The next stream the peer opened; an error once the connection is gone.
    pub async fn accept_stream(&self) -> io::Result<BoxStream> {
        let (send, recv) = self.conn.accept_bi().await.map_err(io::Error::other)?;
        Ok(Box::new(tokio::io::join(recv, send)))
    }

    /// Resolves when the connection is closed, for whatever reason.
    pub async fn closed(&self) -> String {
        self.conn.closed().await.to_string()
    }

    pub fn close(&self) {
        self.conn.close(0u32.into(), b"done");
    }
}
