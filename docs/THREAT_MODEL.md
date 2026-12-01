# SealTor Threat Model

**English** | [繁體中文](zh-TW/THREAT_MODEL.md)

> Draft. Every "protects against / does not protect against" line should map to
> code or a test. Use it as the scope of an audit and report anything that does
> not match the implementation. Protocol details: [PROTOCOL.md](PROTOCOL.md).

## 1. What we protect

| Asset | Goal |
|---|---|
| Message content | readable only by the two parties (including all of their devices) |
| Who talks to whom (social graph) | not inferable by relays, network observers or strangers |
| Device location (IP) | hidden from everyone (Tor) |
| Account identity | cannot be impersonated; removed contacts and revoked devices cannot get back in |
| Local data | nothing readable from a device that is taken while locked |
| Availability | a single contact or relay cannot stop you from receiving messages from others |

## 2. Trust assumptions

- Users exchange invites and link codes over a **secure out-of-band channel** (in person, a verified channel) and compare safety numbers when needed.
- Devices running SealTor are free of malware while in use.
- The cryptographic components are correct: Ed25519, X25519, ChaCha20-Poly1305, HKDF-SHA256, Argon2id, vodozemac Olm, SQLCipher, Tor (Arti).
- The primary device holds the account key: compromising the primary device compromises the account.

## 3. Adversaries and outcomes

### A. Passive network observer (ISP, Wi-Fi, local network)
- **Protected**: they only see that you use Tor — not whom you connect to, the content, or whether you use SealTor (the traffic blends into Tor).
- **Not protected**: the fact that you use Tor; when you are connected.

### B. Malicious or compromised relay
A relay sees: mailbox ids, deposit and fetch times, the envelope size class (1/4/16/64 KiB), and the fetch secret presented by whoever fetches.
- **Protected**:
  - content (E2EE), the sender and the message id (sealed sender);
  - the depositor's IP (the relay is an onion service; depositors connect through Tor);
  - fetching as someone else (requires the fetch secret);
  - tampering with envelopes (authenticated by both the AEAD and Olm).
- **Not protected**:
  - dropping or delaying messages — the sender retries and deposits to every relay of the recipient, but a single relay can make its own path fail;
  - timing correlation: "mailbox X was emptied a few seconds after a deposit";
  - the approximate size of a file: it arrives as a burst of full 64 KiB envelopes, one per 48 KiB chunk;
  - per-mailbox traffic statistics by mailbox id;
  - several relays colluding to compare timings.
- **Not linkable by content:** the copies of one message deposited to a recipient's mailboxes on different relays (and its retries) are separate envelopes with fresh ephemeral keys, so colluding relays cannot match mailboxes by identical bytes. Only timing and size class remain.
- **Not linkable by circuit:** each of our mailboxes is fetched over its own Tor circuit, and deposits into each target mailbox use their own as well. A relay therefore cannot tell that the owner of mailbox X is the one depositing into mailbox Y (which would reveal who talks to whom despite sealed sender), that two deposits to different contacts come from the same sender, or that a retired mailbox and its replacement belong together. Timing can still hint at all of these.

### C. A stranger who obtained your invite
An invite contains: your bundle, device list, a one-time token, relay mailbox ids (and no onion address when you have a mailbox).
- **Protected**: once the token is redeemed by someone else, or has expired (7 days), it cannot make anyone a contact.
- **Not protected**:
  - redeeming it first and becoming your contact. Compare safety numbers and remove the contact if it is not who you expected;
  - knowing your device keys and mailbox ids, and depositing into the mailbox (rate-limited, and the messages are refused). Rotating routes ends this.

### D. A removed contact
- **Protected**:
  - their old invite token is void; they cannot re-join with it;
  - your onion address and mailboxes are rotated, and the new ones go only to other contacts. Old mailboxes close after 24 hours; the old address stops immediately.
- **Not protected**:
  - messages they received before removal;
  - depositing into the old mailboxes during the 24 hours before they close (rate-limited and refused).

### E. A stolen or lost secondary device
- **Protected**:
  - while locked: the database is SQLCipher-encrypted, as strong as the passphrase (Argon2id);
  - after the primary revokes it: contacts and other devices delete it and refuse everything it sends; it has no account key, so it cannot add itself back; old lists do not help (versions only move forward);
  - revocation also rotates routes, so it no longer knows your current address and mailboxes.
- **Not protected**:
  - when unlocked, or with a weak passphrase: the existing conversation history can be read;
  - it keeps receiving new messages until revocation takes effect;
  - contacts that have not received the revocation yet still accept it. Revocations are delivered reliably through the outbox, but have no effect while the contact is offline.

### F. A compromised primary device
- **Not protected**: the attacker holds the account key and can link their own devices and revoke yours. This is the single point of failure of the current design.
- **Loss (not compromise) is recoverable**: the 24-word recovery phrase (the account key itself) lets any linked device become the primary and revoke the lost one,
  or rebuilds the account on a new device (same safety numbers; a new device list versioned by wall-clock time overrides all older lists).
- **A leaked recovery phrase** equals a compromised primary device.

### G. Impersonators (who know your public data but not your private keys)
- **Protected**:
  - impersonating a known device: a new session must prove possession of that device's Olm identity key (3DH), and the intro must be signed by that device key;
  - self-signed fake identities: the list and the cert must be signed by the same account key;
  - man in the middle: detectable by comparing safety numbers. Covered by the test `impersonating_a_known_device_is_refused`.
- **Not protected**: neither side compares safety numbers, and the attacker replaced the code during the initial invite exchange.

### H. Global passive adversary (observes a large share of Tor entry and exit traffic)
- **Not protected**: Tor itself does not prevent end-to-end timing correlation. SealTor has no cover traffic and no delay mixing.

### I. Other local programs / the operating system
- **Partial**:
  - core dumps are disabled for the process, and on Linux it is also marked not-dumpable;
  - keys are held in `Zeroizing` buffers;
  - Arti's keystore exists only in memory.
- **Not protected**:
  - malware running with the same privileges reading the memory of the running process;
  - keyloggers capturing the database passphrase;
  - on desktops the OS key store can hold the database key (`init --keystore`: Keychain / Credential Manager / Secret Service),
    but that only hands protection to the login session: programs running as the same user can usually read it too;
  - Android Keystore / iOS Keychain are not wired up yet (they need the app shells).

### J. A contact sending files
- **Protected**:
  - files are refused unless they come from a contact (the same rules as text);
  - a chunk can only belong to a file of its own sender's account; a file is handed out only once its size and SHA-256 match;
  - the file name is reduced to one path component without control characters, and saving never overwrites an existing file.
- **Not protected**:
  - storage: a contact can send many files (up to 16 MiB each) and fill your disk; there is no per-contact quota yet;
  - harmful content: SealTor does not inspect files. Opening one is up to you and the program you open it with;
  - a saved copy is an ordinary file, no longer protected by the database encryption.

### K. Someone flooding a relay
Opening mailboxes is free and anonymous (any random fetch secret registers one), so a relay cannot tell an attacker's many mailboxes from many users.
- **Protected**:
  - every mailbox registered before the flood keeps its floor (32 KiB by default; half the relay's memory is reserved for floors), so small messages to existing users still get through;
  - one mailbox holds at most 32 MiB, and connections, frames and deposits are rate limited;
  - refused deposits are not lost: they stay in the sender's outbox and are retried, and clients deposit to every relay of the recipient.
- **Not protected**:
  - the shared space and the free mailbox slots: during a flood, new mailboxes are refused and large items (files) may wait until it ends;
  - no proof of work or invitation is required to open a mailbox yet; a private relay is the way to avoid strangers entirely.

## 4. What contacts and your own other devices can see

| Who | Sees |
|---|---|
| Contacts | the public keys, names, onion addresses and mailbox ids (routes) of all your devices, and when messages were sent (`sent_at_ms` and the HLC reveal your clock) |
| Your other devices | everything: contacts, copies of sent messages, verification status |

## 5. Known limitations (explicitly not guaranteed)

1. The recovery phrase is the account key itself: whoever gets it owns the account; if the primary device is compromised, the recovery phrase cannot evict the attacker (only a new account can).
2. No cover traffic; timing and traffic patterns can be analyzed.
3. Onion client authorization is not enabled: anyone who knows an onion address can probe whether you are online (until it is rotated).
4. Arti onion services use experimental APIs and are less mature than C tor.
5. Newly linked devices do not see messages from before the link (a design choice: history is not migrated).
6. Reproducible builds currently cover the Linux x86_64 binaries only; binaries for other platforms cannot yet be verified independently.
7. No third-party audit yet.

## 6. Audit focus

| File | Content |
|---|---|
| `crates/core/src/e2ee.rs` | encryption, unsealing, all authorization rules (§4) |
| `crates/crypto/src/sealed.rs` | envelope |
| `crates/crypto/src/olm.rs`, `crates/crypto/src/lib.rs` | bundle, cert, device list, safety number |
| `crates/core/src/invite.rs` | invites, link codes |
| `crates/core/src/files.rs` | file chunking, checks and completion |
| `crates/core/src/lib.rs` | linking, revocation, rotation flows |
| `crates/storage/src/lib.rs` | transaction boundaries, token redemption, list versions |
| `crates/relay/src/` | mailbox registration, limits, floor and shared-space accounting |

About 5,500 lines in total (including tests).
