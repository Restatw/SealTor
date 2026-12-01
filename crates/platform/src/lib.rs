//! Everything that differs between Windows / macOS / Linux / Android / iOS
//! lives behind this crate, so `sealtor-core` stays platform-neutral.
//!
//! Desktop shells use [`default_data_dir`]. Mobile shells (Android `filesDir`,
//! iOS App Group container) pass their own path into the core instead.

use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("no home directory found; pass --data-dir explicitly")]
    NoDataDir,
    #[error("key store: {0}")]
    KeyStore(String),
}

/// Standard per-user data directory on desktop platforms.
pub fn default_data_dir() -> Result<PathBuf, PlatformError> {
    directories::ProjectDirs::from("org", "SealTor", "SealTor")
        .map(|d| d.data_dir().to_path_buf())
        .ok_or(PlatformError::NoDataDir)
}

/// Secure storage for small secrets (e.g. the 32-byte database key), so a
/// device can unlock without asking for the passphrase every time.
///
/// Implementations:
/// - [`OsKeyStore`] (feature `os-keystore`): Windows Credential Manager / macOS
///   Keychain / Linux Secret Service;
/// - planned: Android Keystore, iOS Keychain (+ Secure Enclave wrapping), in the
///   app shells via FFI.
///
/// Secure Enclave / StrongBox only do P-256, so they wrap the database key;
/// they never hold the ed25519 identity keys directly.
pub trait KeyStore: Send + Sync {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, PlatformError>;
    fn set(&self, name: &str, secret: &[u8]) -> Result<(), PlatformError>;
    fn delete(&self, name: &str) -> Result<(), PlatformError>;
}

/// Process-local key store. For tests and for "ask every time" setups.
#[derive(Default)]
pub struct MemoryKeyStore(std::sync::Mutex<std::collections::HashMap<String, Vec<u8>>>);

impl KeyStore for MemoryKeyStore {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        Ok(self.lock()?.get(name).cloned())
    }
    fn set(&self, name: &str, secret: &[u8]) -> Result<(), PlatformError> {
        self.lock()?.insert(name.to_owned(), secret.to_vec());
        Ok(())
    }
    fn delete(&self, name: &str) -> Result<(), PlatformError> {
        self.lock()?.remove(name);
        Ok(())
    }
}

impl MemoryKeyStore {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, std::collections::HashMap<String, Vec<u8>>>, PlatformError> {
        self.0.lock().map_err(|_| PlatformError::KeyStore("poisoned".into()))
    }
}

/// The OS credential store: macOS Keychain, Windows Credential Manager, or
/// Linux Secret Service (GNOME Keyring, KWallet, ...). Entries are stored
/// under `service` with `name` as the account. Calls block (D-Bus / XPC):
/// run them off async executors.
#[cfg(all(
    feature = "os-keystore",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub struct OsKeyStore {
    service: String,
}

#[cfg(all(
    feature = "os-keystore",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
impl OsKeyStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    fn entry(&self, name: &str) -> Result<keyring::Entry, PlatformError> {
        keyring::Entry::new(&self.service, name).map_err(|e| PlatformError::KeyStore(e.to_string()))
    }
}

#[cfg(all(
    feature = "os-keystore",
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
impl KeyStore for OsKeyStore {
    fn get(&self, name: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        match self.entry(name)?.get_secret() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(PlatformError::KeyStore(e.to_string())),
        }
    }
    fn set(&self, name: &str, secret: &[u8]) -> Result<(), PlatformError> {
        self.entry(name)?
            .set_secret(secret)
            .map_err(|e| PlatformError::KeyStore(e.to_string()))
    }
    fn delete(&self, name: &str) -> Result<(), PlatformError> {
        match self.entry(name)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(PlatformError::KeyStore(e.to_string())),
        }
    }
}

/// Best-effort process hardening: no core dumps, not ptrace-attachable by other users.
/// Returns a list of steps that could not be applied (for logging).
pub fn harden_process() -> Vec<&'static str> {
    let mut failed = Vec::new();
    #[cfg(unix)]
    {
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: plain syscall with a valid pointer to a stack value.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
            failed.push("setrlimit(RLIMIT_CORE)");
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // SAFETY: PR_SET_DUMPABLE takes an integer argument, no pointers.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            failed.push("prctl(PR_SET_DUMPABLE)");
        }
    }
    #[cfg(windows)]
    {
        // TODO: SetErrorMode / WerAddExcludedApplication to avoid crash dumps.
        failed.push("windows hardening not implemented");
    }
    failed
}
