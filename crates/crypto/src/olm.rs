//! End-to-end encryption between two devices: Olm (vodozemac), one double
//! ratchet per device pair.
//!
//! Identity binding:
//! ```text
//! AccountKey --DeviceCert--> DeviceKey --DeviceBundle--> Olm identity key (+ fallback key)
//! ```
//! A [`DeviceBundle`] is signed by the device key, so a contact who trusts the
//! cert also trusts the Olm keys. Olm's triple Diffie-Hellman then proves the
//! peer actually holds the Olm identity secret: a forged sender cannot produce
//! a message that decrypts.
//!
//! Sessions are opened with the recipient's long-lived *fallback* key, so an
//! invite can be used while its issuer is offline (no one-time-key server).
//! Pickles are plain JSON: they are only ever stored inside the SQLCipher database.

use crate::{CryptoError, DeviceCert, DeviceKey, sig_bytes};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use vodozemac::Curve25519PublicKey;
use vodozemac::olm::{Account, AccountPickle, OlmMessage, Session, SessionConfig, SessionPickle};
use zeroize::Zeroizing;

fn olm_err(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::Olm(e.to_string())
}

/// A device's public E2EE keys, signed by its device key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceBundle {
    pub cert: DeviceCert,
    /// Olm Curve25519 identity key.
    pub olm_identity: [u8; 32],
    /// Olm Curve25519 fallback key; anyone holding the bundle can open a session with it.
    pub olm_fallback: [u8; 32],
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

fn bundle_payload(device_pub: &[u8; 32], identity: &[u8; 32], fallback: &[u8; 32]) -> Vec<u8> {
    let mut p = b"sealtor-device-bundle-v1".to_vec();
    p.extend_from_slice(device_pub);
    p.extend_from_slice(identity);
    p.extend_from_slice(fallback);
    p
}

impl DeviceBundle {
    pub fn issue(device: &DeviceKey, cert: DeviceCert, olm_identity: [u8; 32], olm_fallback: [u8; 32]) -> Self {
        let signature = device.sign(&bundle_payload(&cert.device_pub, &olm_identity, &olm_fallback));
        Self {
            cert,
            olm_identity,
            olm_fallback,
            signature,
        }
    }

    /// Checks the account→device cert and the device→Olm-keys signature.
    pub fn verify(&self) -> Result<(), CryptoError> {
        self.cert.verify()?;
        let vk = VerifyingKey::from_bytes(&self.cert.device_pub).map_err(|_| CryptoError::InvalidKey)?;
        let payload = bundle_payload(&self.cert.device_pub, &self.olm_identity, &self.olm_fallback);
        vk.verify(&payload, &Signature::from_bytes(&self.signature))
            .map_err(|_| CryptoError::BadSignature)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        Ok(postcard::to_stdvec(self)?)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(postcard::from_bytes(b)?)
    }
}

/// This device's Olm account (identity key + fallback key).
pub struct OlmAccount(Account);

impl OlmAccount {
    /// New account with a fallback key. Returns it with its public `(identity, fallback)` keys.
    pub fn generate() -> (Self, [u8; 32], [u8; 32]) {
        let mut acct = Account::new();
        acct.generate_fallback_key();
        let fallback = acct
            .fallback_key()
            .values()
            .next()
            .copied()
            .expect("fallback key was just generated");
        let identity = acct.curve25519_key().to_bytes();
        (Self(acct), identity, fallback.to_bytes())
    }

    pub fn to_pickle(&self) -> Result<Zeroizing<String>, CryptoError> {
        Ok(Zeroizing::new(
            serde_json::to_string(&self.0.pickle()).map_err(olm_err)?,
        ))
    }

    pub fn from_pickle(p: &str) -> Result<Self, CryptoError> {
        let pickle: AccountPickle = serde_json::from_str(p).map_err(olm_err)?;
        Ok(Self(Account::from_pickle(pickle)))
    }

    /// Replaces the fallback key and returns the new public key. The previous
    /// one still opens sessions until the *next* rotation (vodozemac keeps two);
    /// the one before it is erased now. Rotating on a schedule bounds how long
    /// a leaked fallback secret can be used to start new sessions.
    pub fn rotate_fallback(&mut self) -> [u8; 32] {
        self.0.generate_fallback_key();
        self.0
            .fallback_key()
            .values()
            .next()
            .copied()
            .expect("fallback key was just generated")
            .to_bytes()
    }

    /// Opens a session towards a device from its bundle keys.
    pub fn outbound(&self, their_identity: &[u8; 32], their_fallback: &[u8; 32]) -> Result<OlmSession, CryptoError> {
        let s = self
            .0
            .create_outbound_session(
                SessionConfig::version_1(),
                Curve25519PublicKey::from_bytes(*their_identity),
                Curve25519PublicKey::from_bytes(*their_fallback),
            )
            .map_err(olm_err)?;
        Ok(OlmSession(s))
    }

    /// Creates the receiving side of a session from a pre-key message and
    /// decrypts it. Fails unless the sender holds the identity key it claims.
    pub fn inbound(&mut self, msg: &OlmCiphertext) -> Result<(OlmSession, Vec<u8>), CryptoError> {
        let OlmMessage::PreKey(pre) = &msg.0 else {
            return Err(CryptoError::Olm("not a pre-key message".into()));
        };
        let r = self
            .0
            .create_inbound_session(SessionConfig::version_1(), pre.identity_key(), pre)
            .map_err(olm_err)?;
        Ok((OlmSession(r.session), r.plaintext))
    }
}

/// One Olm double ratchet with one peer device.
pub struct OlmSession(Session);

impl OlmSession {
    pub fn session_id(&self) -> String {
        self.0.session_id()
    }

    /// `true` once the peer has answered on this session. Until then every
    /// message is a pre-key message (and we attach our introduction).
    pub fn confirmed(&self) -> bool {
        self.0.has_received_message()
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<OlmCiphertext, CryptoError> {
        Ok(OlmCiphertext(self.0.encrypt(plaintext).map_err(olm_err)?))
    }

    pub fn decrypt(&mut self, msg: &OlmCiphertext) -> Result<Vec<u8>, CryptoError> {
        self.0.decrypt(&msg.0).map_err(olm_err)
    }

    pub fn to_pickle(&self) -> Result<Zeroizing<String>, CryptoError> {
        Ok(Zeroizing::new(
            serde_json::to_string(&self.0.pickle()).map_err(olm_err)?,
        ))
    }

    pub fn from_pickle(p: &str) -> Result<Self, CryptoError> {
        let pickle: SessionPickle = serde_json::from_str(p).map_err(olm_err)?;
        Ok(Self(Session::from_pickle(pickle)))
    }
}

/// An Olm message on the wire: `(kind, bytes)`, kind 0 = pre-key, 1 = normal.
pub struct OlmCiphertext(OlmMessage);

impl OlmCiphertext {
    pub fn from_parts(kind: u8, bytes: &[u8]) -> Result<Self, CryptoError> {
        Ok(Self(OlmMessage::from_parts(kind as usize, bytes).map_err(olm_err)?))
    }

    pub fn to_parts(&self) -> (u8, Vec<u8>) {
        let (kind, bytes) = self.0.to_parts();
        (kind as u8, bytes)
    }

    /// For pre-key messages: `(session id, sender's claimed identity key)`.
    pub fn pre_key_info(&self) -> Option<(String, [u8; 32])> {
        match &self.0 {
            OlmMessage::PreKey(p) => Some((p.session_id(), p.identity_key().to_bytes())),
            OlmMessage::Normal(_) => None,
        }
    }
}

/// Safety number for two accounts, shown on both sides for out-of-band comparison
/// (in person, on a call). Same digits regardless of who computes it.
/// 12 groups of 5 digits (~199 bits).
pub fn safety_number(a: &[u8; 32], b: &[u8; 32]) -> String {
    use sha2::{Digest, Sha512};
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    let h = Sha512::new()
        .chain_update(b"sealtor-safety-number-v1")
        .chain_update(lo)
        .chain_update(hi)
        .finalize();
    h.chunks(5)
        .take(12)
        .map(|c| {
            let v = c.iter().fold(0u64, |acc, b| (acc << 8) | *b as u64);
            format!("{:05}", v % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AccountKey;

    fn device(name: &str) -> (DeviceKey, DeviceBundle, OlmAccount) {
        let acct = AccountKey::generate();
        let dev = DeviceKey::generate();
        let cert = DeviceCert::issue(&acct, dev.public(), name, 1);
        let (olm, ik, fb) = OlmAccount::generate();
        let bundle = DeviceBundle::issue(&dev, cert, ik, fb);
        (dev, bundle, olm)
    }

    #[test]
    fn bundle_verifies_and_detects_tampering() {
        let (_, b, _) = device("a");
        b.verify().unwrap();
        DeviceBundle::from_bytes(&b.to_bytes().unwrap())
            .unwrap()
            .verify()
            .unwrap();

        let mut swapped = b.clone();
        swapped.olm_identity = [9; 32];
        assert!(swapped.verify().is_err(), "olm key swap must be detected");

        // A bundle re-signed by a different device key doesn't match the cert.
        let (other, _, _) = device("b");
        let forged = DeviceBundle::issue(&other, b.cert.clone(), [9; 32], [9; 32]);
        assert!(forged.verify().is_err());
    }

    #[test]
    fn session_roundtrip_through_pickles() {
        let (_, alice_b, alice) = device("alice");
        let (_, bob_b, bob) = device("bob");
        let _ = alice_b;

        let mut a2b = alice.outbound(&bob_b.olm_identity, &bob_b.olm_fallback).unwrap();
        let m1 = a2b.encrypt(b"hello").unwrap();
        let m2 = a2b.encrypt(b"again").unwrap();
        let (k, bytes) = m1.to_parts();
        assert_eq!(k, 0, "first messages are pre-key messages");
        assert!(!a2b.confirmed());

        let mut bob = OlmAccount::from_pickle(&bob.to_pickle().unwrap()).unwrap();
        let wire = OlmCiphertext::from_parts(k, &bytes).unwrap();
        let (sid, claimed) = wire.pre_key_info().unwrap();
        assert_eq!(claimed, alice_b_identity(&alice));
        let (mut b2a, pt) = bob.inbound(&wire).unwrap();
        assert_eq!(pt, b"hello");
        assert_eq!(b2a.session_id(), sid);

        // Out of order + through a pickle.
        let mut b2a2 = OlmSession::from_pickle(&b2a.to_pickle().unwrap()).unwrap();
        assert_eq!(b2a2.decrypt(&m2).unwrap(), b"again");
        // Replaying an already-used message key fails.
        assert!(b2a2.decrypt(&m2).is_err());

        let reply = b2a.encrypt(b"hi").unwrap();
        assert_eq!(reply.to_parts().0, 1);
        assert_eq!(a2b.decrypt(&reply).unwrap(), b"hi");
        assert!(a2b.confirmed());
        assert_eq!(a2b.encrypt(b"x").unwrap().to_parts().0, 1);
    }

    #[test]
    fn rotated_fallback_keys_expire_after_one_period() {
        let (mut bob, bob_ik, fb0) = OlmAccount::generate();
        let (alice, _, _) = OlmAccount::generate();
        let first_message = |fb: &[u8; 32]| {
            let mut s = alice.outbound(&bob_ik, fb).unwrap();
            let (k, ct) = s.encrypt(b"hi").unwrap().to_parts();
            OlmCiphertext::from_parts(k, &ct).unwrap()
        };
        let fb1 = bob.rotate_fallback();
        assert_ne!(fb0, fb1);
        // One rotation later the old key still works (invites in flight)...
        assert!(bob.inbound(&first_message(&fb0)).is_ok());
        assert!(bob.inbound(&first_message(&fb1)).is_ok());
        // ...two rotations later it is gone.
        let fb2 = bob.rotate_fallback();
        let mut bob = OlmAccount::from_pickle(&bob.to_pickle().unwrap()).unwrap();
        assert!(bob.inbound(&first_message(&fb0)).is_err());
        assert!(bob.inbound(&first_message(&fb1)).is_ok());
        assert!(bob.inbound(&first_message(&fb2)).is_ok());
    }

    fn alice_b_identity(a: &OlmAccount) -> [u8; 32] {
        a.0.curve25519_key().to_bytes()
    }

    #[test]
    fn impostor_cannot_open_session_as_someone_else() {
        let (_, _, alice) = device("alice");
        let (_, bob_b, mut bob) = device("bob");
        let (_, _, mallory) = device("mallory");
        // Mallory builds a pre-key message, then claims Alice's identity key in it.
        let mut s = mallory.outbound(&bob_b.olm_identity, &bob_b.olm_fallback).unwrap();
        let (k, mut bytes) = s.encrypt(b"i am alice").unwrap().to_parts();
        let alice_ik = alice_b_identity(&alice);
        let mallory_ik = alice_b_identity(&mallory);
        let pos = bytes.windows(32).position(|w| w == mallory_ik).unwrap();
        bytes[pos..pos + 32].copy_from_slice(&alice_ik);
        let forged = OlmCiphertext::from_parts(k, &bytes).unwrap();
        assert!(bob.inbound(&forged).is_err());
    }

    #[test]
    fn safety_number_is_symmetric() {
        let n = safety_number(&[1; 32], &[2; 32]);
        assert_eq!(n, safety_number(&[2; 32], &[1; 32]));
        assert_ne!(n, safety_number(&[1; 32], &[3; 32]));
        assert_eq!(n.split(' ').count(), 12);
        assert!(n.split(' ').all(|g| g.len() == 5));
    }
}
