//! Sealed sender: the outer envelope around every Olm message.
//!
//! ```text
//! envelope = ephemeral X25519 public key (32) || ChaCha20-Poly1305(padded inner)
//! ```
//! Encrypted to the recipient *device* key (its Ed25519 key converted to
//! X25519, as libsodium's `crypto_sign_ed25519_*_to_curve25519` does), with a
//! fresh ephemeral key per message. Whoever carries it (a relay, or anyone
//! observing a mailbox) learns nothing but its size bucket: not the sender,
//! not the message id, not even which device it is for beyond the mailbox.
//!
//! The envelope is not what authenticates the sender: the Olm message inside
//! is (see `olm`). The envelope only hides metadata.
//!
//! Every envelope is padded to one of [`BUCKETS`], so lengths reveal little.

use crate::{CryptoError, DeviceKey};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::montgomery::MontgomeryPoint;
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Envelope sizes in bytes. A message that does not fit the largest is refused.
pub const BUCKETS: [usize; 4] = [1024, 4096, 16 * 1024, 64 * 1024];

const INFO: &[u8] = b"sealtor-sealed-sender-v1";
const TAG: usize = 16;
const EPH: usize = 32;
const LEN: usize = 4;

/// Largest inner message an envelope can carry.
pub const MAX_SEALED_PLAINTEXT: usize = BUCKETS[BUCKETS.len() - 1] - EPH - TAG - LEN;

fn x25519_public(device_pub: &[u8; 32]) -> Result<MontgomeryPoint, CryptoError> {
    let point = CompressedEdwardsY(*device_pub)
        .decompress()
        .ok_or(CryptoError::InvalidKey)?;
    if point.is_small_order() {
        return Err(CryptoError::InvalidKey);
    }
    Ok(point.to_montgomery())
}

fn cipher(
    shared: &MontgomeryPoint,
    eph: &[u8; 32],
    recipient: &[u8; 32],
) -> Result<(ChaCha20Poly1305, Nonce), CryptoError> {
    if shared.0 == [0; 32] {
        return Err(CryptoError::InvalidKey); // low-order point
    }
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(eph);
    salt[32..].copy_from_slice(recipient);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &shared.0);
    let mut okm = Zeroizing::new([0u8; 44]);
    hk.expand(INFO, okm.as_mut()).map_err(|_| CryptoError::InvalidKey)?;
    let c = ChaCha20Poly1305::new(Key::from_slice(&okm[..32]));
    Ok((c, *Nonce::from_slice(&okm[32..])))
}

/// Encrypts `inner` for the device whose Ed25519 public key is `recipient_device_pub`.
pub fn seal_envelope(recipient_device_pub: &[u8; 32], inner: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if inner.len() > MAX_SEALED_PLAINTEXT {
        return Err(CryptoError::TooLarge);
    }
    let bucket = *BUCKETS
        .iter()
        .find(|b| inner.len() + EPH + TAG + LEN <= **b)
        .expect("checked against the largest bucket");
    let mut padded = Zeroizing::new(vec![0u8; bucket - EPH - TAG]);
    padded[..LEN].copy_from_slice(&(inner.len() as u32).to_be_bytes());
    padded[LEN..LEN + inner.len()].copy_from_slice(inner);

    let recipient = x25519_public(recipient_device_pub)?;
    let mut eph_secret = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_secret.as_mut());
    let eph_pub = MontgomeryPoint::mul_base_clamped(*eph_secret).0;
    let shared = recipient.mul_clamped(*eph_secret);
    let (c, nonce) = cipher(&shared, &eph_pub, recipient_device_pub)?;
    let ct = c
        .encrypt(
            &nonce,
            Payload {
                msg: &padded,
                aad: INFO,
            },
        )
        .map_err(|_| CryptoError::BadSignature)?;
    let mut out = Vec::with_capacity(bucket);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&ct);
    debug_assert_eq!(out.len(), bucket);
    Ok(out)
}

/// Removes the envelope addressed to `device`.
pub fn open_envelope(device: &DeviceKey, envelope: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if !BUCKETS.contains(&envelope.len()) {
        return Err(CryptoError::BadSignature);
    }
    let eph: [u8; 32] = envelope[..EPH].try_into().expect("bucket > 32");
    let scalar = Zeroizing::new(device.0.to_scalar_bytes());
    let shared = MontgomeryPoint(eph).mul_clamped(*scalar);
    let (c, nonce) = cipher(&shared, &eph, &device.public())?;
    let padded = Zeroizing::new(
        c.decrypt(
            &nonce,
            Payload {
                msg: &envelope[EPH..],
                aad: INFO,
            },
        )
        .map_err(|_| CryptoError::BadSignature)?,
    );
    let len = u32::from_be_bytes(padded[..LEN].try_into().expect("bucket > 4")) as usize;
    if LEN + len > padded.len() || padded[LEN + len..].iter().any(|b| *b != 0) {
        return Err(CryptoError::BadSignature);
    }
    Ok(padded[LEN..LEN + len].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_padding_and_wrong_recipient() {
        let (bob, eve) = (DeviceKey::generate(), DeviceKey::generate());
        for len in [0, 1, 900, 1000, 5000, MAX_SEALED_PLAINTEXT] {
            let msg = vec![7u8; len];
            let env = seal_envelope(&bob.public(), &msg).unwrap();
            assert!(BUCKETS.contains(&env.len()), "len {len} → {}", env.len());
            assert_eq!(open_envelope(&bob, &env).unwrap(), msg);
            assert!(open_envelope(&eve, &env).is_err());
        }
        // Same size class → same length; fresh ephemeral key → different bytes.
        let (a, b) = (
            seal_envelope(&bob.public(), b"hi").unwrap(),
            seal_envelope(&bob.public(), b"hello there").unwrap(),
        );
        assert_eq!(a.len(), b.len());
        assert_ne!(a[..32], b[..32]);
        assert!(seal_envelope(&bob.public(), &vec![0; MAX_SEALED_PLAINTEXT + 1]).is_err());
    }

    #[test]
    fn tampering_is_detected() {
        let bob = DeviceKey::generate();
        let mut env = seal_envelope(&bob.public(), b"secret").unwrap();
        let last = env.len() - 1;
        env[last] ^= 1;
        assert!(open_envelope(&bob, &env).is_err());
        env[last] ^= 1;
        env[0] ^= 1;
        assert!(open_envelope(&bob, &env).is_err());
        assert!(open_envelope(&bob, &env[..100]).is_err());
    }
}
