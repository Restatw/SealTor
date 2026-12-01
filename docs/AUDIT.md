# Audit Preparation

**English** | [繁體中文](zh-TW/AUDIT.md)

The entry point for a third-party auditor (or a self-review): scope, how to
reproduce every check, which test covers each rule, and known exceptions. The
design is described in [PROTOCOL.md](PROTOCOL.md) and
[THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Scope

| Priority | Files | Content |
|---|---|---|
| High | `crates/core/src/e2ee.rs` | sealing and unsealing, all receiver authorization rules (PROTOCOL §4) |
| High | `crates/crypto/src/sealed.rs` | sealed-sender envelope (Ed25519→X25519, HKDF, ChaCha20-Poly1305, padding) |
| High | `crates/crypto/src/lib.rs`, `crates/crypto/src/olm.rs` | Cert, Bundle, DeviceList signature formats; recovery phrase; Olm wrapper; safety number |
| Medium | `crates/core/src/lib.rs` | linking, revocation, rotation, recovery flows; fallback key rotation |
| Medium | `crates/core/src/invite.rs` | invites, link codes |
| Medium | `crates/core/src/files.rs` | file chunks: validation, completion, name cleaning |
| Medium | `crates/storage/src/lib.rs` | transaction boundaries, token redemption, list versions, SQLCipher initialization |
| Medium | `crates/relay/src/` | mailbox registration, leases, limits |
| Low | `crates/core/src/net.rs`, `crates/transport/` | transport, retries, rate limits |
| External | `third_party/sysinfo-0.38.4` | only one function changed (see `third_party/README.md`) |

Design decisions that deserve particular scrutiny:

1. The same device Ed25519 key is used for signing and, converted to X25519, for opening envelopes (§2.1).
2. On linking, the new device switches identity in place (`accept_link`, `Inner::set_me`).
3. "Newer version wins" for device lists, and wall-clock time as the version on recovery (`init_recovered`).
4. The guarantee that nothing is written before a refusal (`Store::atomic`; fuzzing checks it with `state_fingerprint`).

## 2. Reproducing every check

Everything runs in Docker; no local Rust installation is needed.

| Check | Command |
|---|---|
| Unit, integration and property tests | `docker compose run --rm dev cargo test --workspace` |
| Lint | `docker compose run --rm dev cargo clippy --workspace --all-targets --features sealtor-core/fuzzing -- -D warnings` |
| Fuzzing (nightly) | `docker compose --profile fuzz run --rm fuzz 3600` (1 hour per target) |
| e2e on a private Tor network | `docker compose --profile e2e run --rm e2e` |
| Dependencies (advisories, licenses, sources) | `cargo deny check` (configured in `deny.toml`; CI uses cargo-deny-action) |
| Reproducible build | `docker compose --profile repro run --rm repro`, run twice and compare `target/repro/SHA256SUMS` |
| Long-running test on public Tor | `docker compose --profile soak up -d soak`; `scripts/soak_report.py` produces statistics |

## 3. Receiver rules and their tests

Every `refuse!` has a deliberately forged message proving that it is refused,
and for the right reason: `crates/core/src/e2ee/tests/rules.rs` (`rules_for_*`).
In addition, the property tests in `fuzzing.rs` and the `fuzz/` targets check the
overall invariants.

| Rule (refusal reason) | Test |
|---|---|
| not addressed to this device | `rules_for_a_known_contact_device` |
| message id already used | `rules_for_a_known_contact_device` |
| malformed ciphertext | `rules_for_a_known_contact_device` |
| no session with this sender | `rules_for_unknown_devices` |
| cannot decrypt | `rules_for_unknown_devices` |
| malformed payload | `rules_for_a_known_contact_device` |
| header does not match payload | `rules_for_a_known_contact_device` |
| invalid device bundle / bundle belongs to another account / device is not on its account's device list (intro checks) | `rules_for_a_known_contact_device` |
| bundle belongs to another device | `impersonating_a_known_device_is_refused` |
| unexpected link message | `rules_for_a_known_contact_device` |
| sender account mismatch | `fuzzing::tests::*` (property tests) |
| new session with an untrusted identity key | `impersonating_a_known_device_is_refused` |
| identity key does not match the bundle | `rules_for_unknown_devices`, `rules_for_linking` |
| device is not on its account's device list (new device of a known account) | `rules_for_unknown_devices` (including the "newer version is accepted" control case) |
| contact request without an invite | `request_without_invite_is_refused` |
| invite unknown, already used or expired | `invite_admits_exactly_one_device`, `removed_contact_cannot_come_back_with_old_invite` |
| unknown sender | `rules_for_unknown_devices` |
| plain text from an own device | `rules_for_own_devices` |
| sync message from another account | `rules_for_a_known_contact_device`, `rules_for_files`, `fuzzing::tests::authorization_by_sender_and_content` |
| sync of our own account | `rules_for_own_devices` |
| invalid device list | `rules_for_a_known_contact_device`, `rules_for_linking` |
| link without introduction | `rules_for_linking` |
| no matching link request | `rules_for_linking`, `linking_needs_the_code_and_the_primary` |
| this device already has contacts | `rules_for_linking` |
| cert is not for this device | `rules_for_linking` |
| cert is not from the sender's account | `rules_for_linking` |
| file from an own device | `rules_for_files_from_own_devices` |
| invalid file description | `rules_for_files` |
| file id already used | `rules_for_files` |
| invalid file chunk | `rules_for_files` |

**Structurally unreachable** (kept as defense in depth; auditors, please confirm the reasoning):

| Rule | Why it is unreachable |
|---|---|
| introduction does not match the known device | the intro's device id must equal the sender device (checked earlier); the id is the first 16 bytes of the public key, so swapping keys needs a 128-bit prefix collision |
| device was removed from its account | applying a list deletes removed devices, after which they are unknown devices ("no session") |
| unknown device for this contact | the same prefix argument; only a contact row with neither devices nor a list could trigger it |
| own account without a device list | opening the database always creates the self row and its list |
| the second "unexpected link message", and "sender account mismatch" in accept_link | earlier checks already return for these inputs |

How this was measured: temporarily make `refuse!` print its reason, run the full
test suite, and compare against every `refuse!` in the code (2026-12-01: every
reachable rule is triggered).

## 4. Known exceptions and limitations

- `deny.toml` ignores 3 RustSec advisories, each with a reason and a removal condition: rsa private-key timing side channel (Arti only verifies), SQLite `-wal` CVE (needs local write access; no fixed SQLCipher release yet), curve25519-dalek AVX-512 (compiled only on nightly).
- Known limitations: see THREAT_MODEL §5.
- Low coverage of the `envelope` fuzz target is expected: random input does not get past the AEAD. The deeper logic is covered by the `sealed` and `payload` targets.
