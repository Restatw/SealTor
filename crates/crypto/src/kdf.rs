//! Passphrase → database key derivation (Argon2id).
//!
//! The salt and parameters are not secret; they are stored next to the
//! database (see `sealtor-core`'s key file). Mobile devices may pick lighter
//! parameters, which is why they travel with the salt instead of being constants.

use crate::CryptoError;
use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const SALT_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Iterations.
    pub t: u32,
    /// Parallelism.
    pub p: u32,
}

impl Default for KdfParams {
    /// Desktop default: 64 MiB, 3 passes (OWASP-recommended range for Argon2id).
    fn default() -> Self {
        Self {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

impl KdfParams {
    /// Lighter setting for phones: 32 MiB, 3 passes.
    pub const MOBILE: Self = Self {
        m_kib: 32 * 1024,
        t: 3,
        p: 1,
    };

    /// Minimal cost. Tests only — never use for real data.
    pub const INSECURE_TEST_ONLY: Self = Self { m_kib: 8, t: 1, p: 1 };
}

pub fn random_salt() -> [u8; SALT_LEN] {
    let mut s = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut s);
    s
}

/// Derives a 32-byte key. Costs real CPU/memory by design: call it off the async runtime.
pub fn derive_db_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|e| CryptoError::Kdf(e.to_string()))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, p)
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|e| CryptoError::Kdf(e.to_string()))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_and_salted() {
        let p = KdfParams::INSECURE_TEST_ONLY;
        let s1 = [1u8; SALT_LEN];
        let s2 = [2u8; SALT_LEN];
        let a = derive_db_key(b"pw", &s1, p).unwrap();
        assert_eq!(*a, *derive_db_key(b"pw", &s1, p).unwrap());
        assert_ne!(*a, *derive_db_key(b"pw", &s2, p).unwrap());
        assert_ne!(*a, *derive_db_key(b"pW", &s1, p).unwrap());
    }

    #[test]
    fn rejects_invalid_params() {
        let bad = KdfParams { m_kib: 1, t: 0, p: 1 };
        assert!(derive_db_key(b"pw", &[0; SALT_LEN], bad).is_err());
    }
}
