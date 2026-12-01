//! The KDF parameter file (`sealtor.kdf`) stored next to the database.
//!
//! It holds only public values (salt + Argon2id cost), so it is plain text:
//!
//! ```text
//! sealtor-kdf v1
//! alg argon2id
//! m_kib 65536
//! t 3
//! p 1
//! salt 0123456789abcdef0123456789abcdef
//! ```
//!
//! Passphrase changes write `sealtor.kdf.new` first, re-key the database, then
//! rename it over `sealtor.kdf`. If the process dies in between, the next
//! unlock tries both files (see `unlock` in lib.rs).

use crate::{CoreError, Result};
use sealtor_crypto::kdf::{self, KdfParams, SALT_LEN};
use std::io::Write;
use std::path::Path;
use zeroize::Zeroizing;

pub const KDF_FILE: &str = "sealtor.kdf";
pub const KDF_FILE_NEW: &str = "sealtor.kdf.new";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyFile {
    pub params: KdfParams,
    pub salt: [u8; SALT_LEN],
}

impl KeyFile {
    pub fn generate(params: KdfParams) -> Self {
        Self {
            params,
            salt: kdf::random_salt(),
        }
    }

    pub fn derive(&self, passphrase: &str) -> Result<Zeroizing<[u8; 32]>> {
        Ok(kdf::derive_db_key(passphrase.as_bytes(), &self.salt, self.params)?)
    }

    pub fn encode(&self) -> String {
        format!(
            "sealtor-kdf v1\nalg argon2id\nm_kib {}\nt {}\np {}\nsalt {}\n",
            self.params.m_kib,
            self.params.t,
            self.params.p,
            hex::encode(self.salt)
        )
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        if lines.next()? != "sealtor-kdf v1" {
            return None;
        }
        let (mut alg, mut m, mut t, mut p, mut salt) = (None, None, None, None, None);
        for line in lines {
            let (k, v) = line.split_once(' ')?;
            match k {
                "alg" => alg = Some(v),
                "m_kib" => m = v.parse().ok(),
                "t" => t = v.parse().ok(),
                "p" => p = v.parse().ok(),
                "salt" => salt = hex::decode(v).ok()?.try_into().ok(),
                _ => return None,
            }
        }
        if alg? != "argon2id" {
            return None;
        }
        Some(Self {
            params: KdfParams {
                m_kib: m?,
                t: t?,
                p: p?,
            },
            salt: salt?,
        })
    }

    pub fn read(path: &Path) -> Result<Option<Self>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text)
                .map(Some)
                .ok_or_else(|| CoreError::Internal(format!("malformed key file {}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Write-to-temp + fsync + rename, so readers never see a half-written file.
    pub fn write_atomic(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(self.encode().as_bytes())?;
            f.sync_all()?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_parse_roundtrip() {
        let k = KeyFile::generate(KdfParams::default());
        assert_eq!(KeyFile::parse(&k.encode()), Some(k));
        assert_eq!(KeyFile::parse("garbage"), None);
        assert_eq!(KeyFile::parse(&k.encode().replace("argon2id", "scrypt")), None);
    }
}
