//! Mobile bindings — intentionally empty in M1.
//!
//! Plan:
//! - Add `uniffi` and expose a `SealTor` object wrapping `sealtor_core::Core`
//!   with `start(mode)`, `pause()`, `resume()`, `fetch_once(timeout)`, `send`, ...
//! - Events are delivered through a foreign callback interface.
//! - The app passes in the data dir (Android `filesDir`, iOS App Group container)
//!   and the DB key (Android Keystore / iOS Keychain).
//! - Targets: aarch64-linux-android, x86_64-linux-android (via cargo-ndk);
//!   aarch64-apple-ios, aarch64-apple-ios-sim (xcframework, built on macOS CI).

pub use sealtor_core as core;
pub use sealtor_platform as platform;
pub use sealtor_transport as transport;
