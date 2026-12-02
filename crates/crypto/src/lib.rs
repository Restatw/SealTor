//! Identity model for multi-device:
//!
//! ```text
//! AccountKey (long-term root, backed up)  --signs-->  DeviceCert { device pubkey }
//! DeviceKey  (one per device, never leaves it)
//! ```
//!
//! Contacts trust the account; they learn which devices currently belong to it
//! from a versioned [`DeviceList`] signed by the account key. A cert alone is
//! not enough: a device missing from the newest list is revoked.

pub mod kdf;
pub mod olm;
pub mod sealed;

pub use olm::{DeviceBundle, OlmAccount, OlmCiphertext, OlmSession, safety_number};
pub use sealed::{MAX_SEALED_PLAINTEXT, open_envelope, seal_envelope};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand_core::OsRng;
use sealtor_proto::{AccountId, DeviceId};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("invalid key bytes")]
    InvalidKey,
    #[error("signature verification failed")]
    BadSignature,
    #[error("key derivation: {0}")]
    Kdf(String),
    #[error("encode: {0}")]
    Encode(#[from] postcard::Error),
    #[error("olm: {0}")]
    Olm(String),
    #[error("message too large")]
    TooLarge,
    #[error("not a valid 24-word recovery phrase (check the words and their order)")]
    InvalidPhrase,
}

fn short_id(pk: &VerifyingKey) -> [u8; 16] {
    // Truncated public key: ids are lookup handles only. Every trust decision
    // checks the full key (certs, bundles, Olm), so a colliding id gains nothing.
    let mut id = [0u8; 16];
    id.copy_from_slice(&pk.as_bytes()[..16]);
    id
}

/// Long-term account root key.
pub struct AccountKey(SigningKey);

/// Per-device signing key.
pub struct DeviceKey(SigningKey);

macro_rules! key_common {
    ($t:ty, $id:ty) => {
        impl $t {
            pub fn generate() -> Self {
                Self(SigningKey::generate(&mut OsRng))
            }
            pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
                let arr: [u8; 32] = b.try_into().map_err(|_| CryptoError::InvalidKey)?;
                Ok(Self(SigningKey::from_bytes(&arr)))
            }
            /// Secret key bytes. Caller is responsible for protecting them.
            pub fn to_bytes(&self) -> [u8; 32] {
                self.0.to_bytes()
            }
            pub fn public(&self) -> [u8; 32] {
                self.0.verifying_key().to_bytes()
            }
            pub fn id(&self) -> $id {
                short_id(&self.0.verifying_key())
            }
        }
    };
}
key_common!(AccountKey, AccountId);
key_common!(DeviceKey, DeviceId);

impl AccountKey {
    fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }

    /// Signs a statement made by the account (group rosters, invites, …).
    /// `msg` must start with its own domain tag (e.g. `sealtor-roster-v1`),
    /// so a statement of one kind can never pass as another.
    pub fn sign_statement(&self, msg: &[u8]) -> [u8; 64] {
        self.sign(msg)
    }

    /// The account key as a 24-word BIP39 (English) recovery phrase. It *is*
    /// the key: whoever has the phrase controls the account.
    pub fn to_phrase(&self) -> zeroize::Zeroizing<String> {
        let seed = zeroize::Zeroizing::new(self.0.to_bytes());
        let m = bip39::Mnemonic::from_entropy(seed.as_ref()).expect("32 bytes is a valid BIP39 entropy length");
        zeroize::Zeroizing::new(m.to_string())
    }

    /// Restores the key from [`AccountKey::to_phrase`] output (case and
    /// spacing are forgiven; the BIP39 checksum catches typos).
    pub fn from_phrase(phrase: &str) -> Result<Self, CryptoError> {
        let normalized = zeroize::Zeroizing::new(
            phrase
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" "),
        );
        let m = bip39::Mnemonic::parse_normalized(&normalized).map_err(|_| CryptoError::InvalidPhrase)?;
        let entropy = zeroize::Zeroizing::new(m.to_entropy());
        if entropy.len() != 32 {
            return Err(CryptoError::InvalidPhrase);
        }
        Self::from_bytes(&entropy)
    }
}

/// Checks a signature made with [`AccountKey::sign_statement`].
pub fn verify_statement(account_pub: &[u8; 32], msg: &[u8], signature: &[u8; 64]) -> Result<(), CryptoError> {
    let vk = VerifyingKey::from_bytes(account_pub).map_err(|_| CryptoError::InvalidKey)?;
    vk.verify(msg, &Signature::from_bytes(signature))
        .map_err(|_| CryptoError::BadSignature)
}

/// The short id of an account public key (`H16`).
pub fn account_id_of(account_pub: &[u8; 32]) -> Result<AccountId, CryptoError> {
    Ok(short_id(
        &VerifyingKey::from_bytes(account_pub).map_err(|_| CryptoError::InvalidKey)?,
    ))
}

impl DeviceKey {
    /// Signs `msg`; callers must domain-separate their payloads.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        self.0.sign(msg).to_bytes()
    }
}

/// Statement "device `device_pub` belongs to account `account_pub`", signed by the account key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    pub account_pub: [u8; 32],
    pub device_pub: [u8; 32],
    pub device_name: String,
    pub issued_at_ms: u64,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

pub mod sig_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(v: &[u8; 64], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
        let v: Vec<u8> = Vec::deserialize(d)?;
        v.try_into()
            .map_err(|_| serde::de::Error::custom("signature must be 64 bytes"))
    }
}

fn cert_payload(account_pub: &[u8; 32], device_pub: &[u8; 32], name: &str, ts: u64) -> Vec<u8> {
    let mut p = b"sealtor-device-cert-v1".to_vec();
    p.extend_from_slice(account_pub);
    p.extend_from_slice(device_pub);
    p.extend_from_slice(&ts.to_be_bytes());
    p.extend_from_slice(name.as_bytes());
    p
}

impl DeviceCert {
    pub fn issue(account: &AccountKey, device_pub: [u8; 32], device_name: &str, issued_at_ms: u64) -> Self {
        let account_pub = account.public();
        let sig = account
            .0
            .sign(&cert_payload(&account_pub, &device_pub, device_name, issued_at_ms));
        Self {
            account_pub,
            device_pub,
            device_name: device_name.to_owned(),
            issued_at_ms,
            signature: sig.to_bytes(),
        }
    }

    pub fn verify(&self) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.account_pub).map_err(|_| CryptoError::InvalidKey)?;
        let payload = cert_payload(
            &self.account_pub,
            &self.device_pub,
            &self.device_name,
            self.issued_at_ms,
        );
        vk.verify(&payload, &Signature::from_bytes(&self.signature))
            .map_err(|_| CryptoError::BadSignature)
    }

    pub fn account_id(&self) -> Result<AccountId, CryptoError> {
        Ok(short_id(
            &VerifyingKey::from_bytes(&self.account_pub).map_err(|_| CryptoError::InvalidKey)?,
        ))
    }

    pub fn device_id(&self) -> Result<DeviceId, CryptoError> {
        Ok(short_id(
            &VerifyingKey::from_bytes(&self.device_pub).map_err(|_| CryptoError::InvalidKey)?,
        ))
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        Ok(postcard::to_stdvec(self)?)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(postcard::from_bytes(b)?)
    }
}

/// "These are all the devices of account `account_pub`", signed by the account key.
/// Higher `version` wins; receivers drop devices that are not in the newest list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceList {
    pub account_pub: [u8; 32],
    pub version: u64,
    /// Device public keys.
    pub devices: Vec<[u8; 32]>,
    #[serde(with = "sig_bytes")]
    pub signature: [u8; 64],
}

fn list_payload(account_pub: &[u8; 32], version: u64, devices: &[[u8; 32]]) -> Vec<u8> {
    let mut p = b"sealtor-device-list-v1".to_vec();
    p.extend_from_slice(account_pub);
    p.extend_from_slice(&version.to_be_bytes());
    p.extend_from_slice(&(devices.len() as u64).to_be_bytes());
    for d in devices {
        p.extend_from_slice(d);
    }
    p
}

impl DeviceList {
    pub fn issue(account: &AccountKey, version: u64, mut devices: Vec<[u8; 32]>) -> Self {
        devices.sort();
        devices.dedup();
        let account_pub = account.public();
        let signature = account.sign(&list_payload(&account_pub, version, &devices));
        Self {
            account_pub,
            version,
            devices,
            signature,
        }
    }

    pub fn verify(&self) -> Result<(), CryptoError> {
        let vk = VerifyingKey::from_bytes(&self.account_pub).map_err(|_| CryptoError::InvalidKey)?;
        vk.verify(
            &list_payload(&self.account_pub, self.version, &self.devices),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| CryptoError::BadSignature)
    }

    pub fn contains(&self, device_pub: &[u8; 32]) -> bool {
        self.devices.contains(device_pub)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        Ok(postcard::to_stdvec(self)?)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CryptoError> {
        Ok(postcard::from_bytes(b)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cert_roundtrip_and_tamper() {
        let acct = AccountKey::generate();
        let dev = DeviceKey::generate();
        let cert = DeviceCert::issue(&acct, dev.public(), "laptop", 42);
        cert.verify().unwrap();
        assert_eq!(cert.device_id().unwrap(), dev.id());
        assert_eq!(cert.account_id().unwrap(), acct.id());

        let decoded = DeviceCert::from_bytes(&cert.to_bytes().unwrap()).unwrap();
        decoded.verify().unwrap();

        let mut bad = cert.clone();
        bad.device_name = "evil".into();
        assert!(bad.verify().is_err());
    }

    #[test]
    fn device_list_signed_and_tamper_evident() {
        let acct = AccountKey::generate();
        let (d1, d2) = (DeviceKey::generate(), DeviceKey::generate());
        let list = DeviceList::issue(&acct, 2, vec![d2.public(), d1.public()]);
        list.verify().unwrap();
        assert!(list.contains(&d1.public()) && list.contains(&d2.public()));
        let decoded = DeviceList::from_bytes(&list.to_bytes().unwrap()).unwrap();
        decoded.verify().unwrap();

        let mut added = list.clone();
        added.devices.push(DeviceKey::generate().public());
        assert!(added.verify().is_err());
        let mut older = list.clone();
        older.version = 1;
        assert!(older.verify().is_err());
        // Signed by another account: does not verify under this account's key.
        let mut foreign = DeviceList::issue(&AccountKey::generate(), 2, vec![d1.public()]);
        foreign.account_pub = acct.public();
        assert!(foreign.verify().is_err());
    }

    #[test]
    fn recovery_phrase_roundtrip_and_typos() {
        let acct = AccountKey::generate();
        let phrase = acct.to_phrase();
        assert_eq!(phrase.split(' ').count(), 24);
        let back = AccountKey::from_phrase(&format!("  {}  ", phrase.to_uppercase())).unwrap();
        assert_eq!(back.public(), acct.public());
        // A swapped word breaks the checksum (or yields another key, never silently ours).
        let mut words: Vec<&str> = phrase.split(' ').collect();
        words.swap(0, 1);
        if let Ok(k) = AccountKey::from_phrase(&words.join(" ")) {
            assert_ne!(k.public(), acct.public());
        }
        assert!(AccountKey::from_phrase("abandon abandon").is_err());
        assert!(AccountKey::from_phrase(&phrase.replacen(phrase.split(' ').next().unwrap(), "zzzz", 1)).is_err());
    }

    #[test]
    fn key_bytes_roundtrip() {
        let k = DeviceKey::generate();
        let k2 = DeviceKey::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(k.public(), k2.public());
    }
}
