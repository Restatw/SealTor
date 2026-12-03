# SealTor Protocol Specification (protocol v6, database schema v15)

**English** | [繁體中文](zh-TW/PROTOCOL.md)

This document describes the wire format, the cryptographic structures and **every
receiver-side validation rule**. It is the reference an audit checks the
implementation against. Any mismatch between code and this document is a bug,
whichever side is wrong.

Notation: `‖` concatenation; `BE64(x)` 8-byte big-endian; `postcard(x)`
[postcard](https://docs.rs/postcard) serialization; `H16(pk)` the first 16 bytes
of a 32-byte public key (`AccountId` / `DeviceId`, used only as a lookup key —
every trust decision compares full public keys).

---

## 1. Keys and identities

| Key | Algorithm | Stored | Purpose |
|---|---|---|---|
| AccountKey | Ed25519 | encrypted database of the **primary device only** | signs DeviceCert, DeviceList |
| DeviceKey | Ed25519 | encrypted database of each device | signs DeviceBundle; converted to X25519 to open sealed-sender envelopes |
| Olm identity / fallback | Curve25519 (vodozemac) | Olm account pickle (in the encrypted database) | Olm 3DH session setup |
| Onion service key | Ed25519 seed | encrypted database | stable `.onion` address, rotatable |
| Mailbox fetch secret | 32 random bytes | encrypted database | proves mailbox ownership to a relay |
| Database key | Argon2id(passphrase, salt) or 32 bytes from the platform key store | never on disk | SQLCipher raw key |

### 1.1 DeviceCert (account → device)
```
signed = "sealtor-device-cert-v1" ‖ account_pub ‖ device_pub ‖ BE64(issued_at_ms) ‖ device_name(UTF-8)
DeviceCert { account_pub, device_pub, device_name, issued_at_ms, signature = Ed25519(AccountKey, signed) }
```

### 1.2 DeviceBundle (device → Olm keys)
```
signed = "sealtor-device-bundle-v1" ‖ device_pub ‖ olm_identity ‖ olm_fallback
DeviceBundle { cert, olm_identity, olm_fallback, signature = Ed25519(DeviceKey, signed) }
```
`verify()` = the cert signature is valid **and** the bundle signature verifies under `cert.device_pub`.

### 1.3 DeviceList (all current devices of an account)
```
devices are sorted and de-duplicated first
signed = "sealtor-device-list-v1" ‖ account_pub ‖ BE64(version) ‖ BE64(len) ‖ device_pub_1 ‖ … ‖ device_pub_n
DeviceList { account_pub, version, devices, signature = Ed25519(AccountKey, signed) }
```
- Versions only move forward: a receiver stores a list only if its `version` is **strictly greater** than the stored one (`set_device_list`).
- Applying a new list deletes every device of that account whose `device_pub` is not on it (sessions, routes and outbox entries included).
- A newer list of a **contact** (from an intro, a `DeviceList`, a `Contact` sync or an invite) that adds a device the list before did not have, or that comes from an account restored with its recovery phrase (`version` ≥ 10^12, a wall-clock value that ordinary lists counting up from 1 never reach, and none of the earlier devices on it), is shown to the user (`ContactDevicesChanged`), and the contact is no longer verified. Someone holding the contact's account key or phrase would do the same, so the safety number has to be compared again. The first list learned of an account is not a change.
- `list_covers(list, bundle)` = list signature valid ∧ `list.account_pub == bundle.cert.account_pub` ∧ the list contains `bundle.cert.device_pub`.

### 1.4 Safety number
```
(lo, hi) = the two account_pub values, sorted bytewise
h = SHA-512("sealtor-safety-number-v1" ‖ lo ‖ hi)
safety number = the first 12 groups of 5 bytes of h; each group (big-endian integer mod 100000), zero-padded to 5 digits, space-separated
```

---

## 2. Wire format

Each connection carries a sequence of frames: `BE32(length) ‖ postcard(Frame)`, at most 256 KiB each.

```
Frame =
  Hello { version: u16 }                 first frame from the connecting side (client↔client); version must be 6
  Envelope { envelope: bytes }           one sealed-sender envelope
  Ack { message_id }                     the receiver has persisted the message
  Reject { message_id, reason }          permanent refusal; the sender stops retrying
  Error { reason }                       protocol error; the connection is closed afterwards
  MailboxPut { mailbox_id, blob }        → MailboxPutOk | Error
  MailboxFetch { secret, max }           → MailboxItems { items: [{seq, blob}] } (does not delete; also registers / renews the mailbox;
                                           at most 100 items and 192 KiB of blobs, but always at least one item, so the reply fits a frame)
  MailboxAck { secret, up_to_seq }       → MailboxAckOk (deletes seq ≤ up_to_seq)
  MailboxClose { secret }                → MailboxClosed (deletes the whole mailbox)
```
`mailbox_id = SHA-256("sealtor-mailbox-v1" ‖ secret)[..16]`.

### 2.1 Sealed-sender envelope
```
inner      = postcard(Sealed { message_id, sender_device, recipient_device, kind: u8, ciphertext })
padded     = BE32(len(inner)) ‖ inner ‖ 0x00…   padded to bucket − 48 bytes
bucket     ∈ {1024, 4096, 16384, 65536}, the smallest that fits
R          = recipient device's Ed25519 public key converted to Montgomery form (small-order points rejected)
e          = 32 random bytes; E = X25519(e, basepoint)
S          = X25519(e, R); rejected if all zero
okm        = HKDF-SHA256(salt = E ‖ recipient_device_pub, ikm = S, info = "sealtor-sealed-sender-v1", 44 bytes)
key, nonce = okm[0..32], okm[32..44]
envelope   = E ‖ ChaCha20-Poly1305(key, nonce, aad = "sealtor-sealed-sender-v1", padded)
```
Receiver: the length must equal a bucket; a decryption failure, an out-of-range
length field, or non-zero padding → discard. The private side uses
`SigningKey::to_scalar_bytes()` (same as libsodium
`crypto_sign_ed25519_sk_to_curve25519`).

### 2.2 Olm layer
- vodozemac Olm (`SessionConfig::version_1()`), one double ratchet per device pair.
- New sessions use the peer bundle's identity + **fallback** key (there is no one-time-key server).
- The fallback key rotates every 7 days: the bundle is re-signed and every known device is marked as needing a re-introduction, so the new bundle goes out with the next message.
  The replaced key is kept for one more period (covering 7-day invites and messages in flight) and then deleted, so any fallback private key is usable for at most 14 days.
- `kind` 0 = pre-key message (creates a session), 1 = normal message.
- Each message is Olm-encrypted exactly once: the inner message (`postcard(Sealed)`) is stored in the outbox and reused on retries, so retries never advance the ratchet.
- The sealed-sender envelope around it (§2.1) is made anew for **every** send: each direct attempt, each retry and each relay mailbox gets its own ephemeral key. Relays that compare what they hold therefore find no common bytes between the copies of one message. (Outbox entries written before schema v11 hold a whole envelope and are sent unchanged.)

### 2.3 Payload (Olm plaintext)
```
Payload {
  message_id,            must equal Sealed.message_id
  sender_account,        H16(sender account public key)
  counter, sent_at_ms, hlc,
  intro: Option<Intro>,  attached while the session is unconfirmed (nothing received from the peer yet) or the peer needs a re-introduction
  content: Content,
}
Intro { bundle: DeviceBundle, list: DeviceList, token: Option<[u8;16]>, routes: Routes }
Routes { version, address: Option<String>, mailboxes: [(relay address, mailbox_id)] }

Content =
  Text(String)                              text for a contact
  Routes(Routes)                            my routes (on change, or as a contact request / introduction)
  DeviceList(DeviceList)                    my account's devices changed
  SentText { peer, text }                   ┐
  Contact(ContactSync)                      │ only from other devices of my own account
  ContactRemoved(AccountId)                 ┘
  Link(Link)                                only to a new device waiting to be linked
  File(FileOffer)                           a file for a contact (see §2.4)
  SentFile { peer, file: FileOffer }        only from other devices of my own account
  FileChunk { file_id, index: u32, data }   bytes [index × 48 KiB, …) of a file of the sender's account
  FastOffer(FastOffer)                      ┐ fast path negotiation (FAST_PATH.md); contacts only,
  FastAnswer(FastAnswer)                    ┘ never between own devices
  Removed14 … Removed29                     placeholders for the persona and group messages of 0.3.x; always refused
  SeqState(SeqState)                        sequence state and confirmations (§8.3); only from a known device
FastOffer   { session: [u8;16], cert: SHA-256 of the QUIC certificate, candidates: [FastCandidate] (≤ 16), expires_ms }
FastAnswer  { session, cert: Option<…> (None = declined), candidates: [FastCandidate] }
FastCandidate { path: lan|upnp|direct|relayed, addr: "ip:port" (≤ 64 bytes; `lan` must be a private or loopback IPv4) }
FileOffer   { file_id: [u8;16], name, size: u64, sha256: [u8;32], chunks: u32 }
ContactSync { account, name, verified, list: Option<DeviceList>, devices: [DeviceInfo] }
DeviceInfo  { bundle, routes, intro_token: Option<[u8;16]> }
Link        { token, cert: DeviceCert, list: DeviceList, devices: [DeviceInfo] }
```

### 2.4 Files
A file is sent as ordinary messages, so it is encrypted, sealed, delivered,
retried and de-duplicated exactly like text:
- the sender splits it into `FileChunk`s of 48 KiB (the last one shorter): each
  one fills the largest envelope (64 KiB), so the envelopes show only how many
  chunks there are;
- one `File` message describes it; it is what the conversation shows. It is
  queued after the chunks but may arrive before, between or after them;
- a file is identified by `(sender account, file_id)`, so chunks can only
  belong to files of their own sender's account;
- at most 16 MiB (342 chunks); `name` is a single path component without
  control characters, at most 255 bytes, not starting with `.`;
- once the description and every chunk are here, the receiver checks the
  size and SHA-256 and marks the file complete or corrupt. Only complete
  files can be saved. Files stay in the database until the user saves a copy.

Clients that predate files refuse these messages as a malformed payload.

---

## 3. Codes exchanged out of band

| Code | Format | Content | Validity |
|---|---|---|---|
| Invite | `sealtor4:` + base64url(postcard(Invite)) | `Invite { bundle, list, token, routes(version 0) }` | 7 days, bound to the first **account** that redeems it |
| Link code | `sealtor-link1:` + base64url(postcard(LinkRequest)) | `LinkRequest { bundle, token, routes }` | 10 minutes |

- Decoding an invite verifies the bundle signature and `list_covers(list, bundle)`.
- When the inviter has a relay mailbox, the invite does **not** contain the onion address (it is only sent to accepted contacts, inside the encrypted channel).
- A link code's bundle is signed by a throwaway temporary account of the new device; the primary trusts only its `device_pub` and Olm public keys (bound by the device key signature).

---

## 4. Receiver processing (`e2ee::open`)

All checks complete **before any write**; writes happen in a single transaction
(`Store::atomic`). If any check fails → refuse (direct connections get `Reject`;
mailbox items are dropped) and the database is unchanged.

### 4.1 Unsealing and decryption
1. Open the envelope (§2.1). On failure: direct connections get `Error` and are closed; mailbox items are dropped.
2. `recipient_device` = this device, and `sender_device` ≠ this device.
3. De-duplication: same `message_id` from the same sender device already stored → `Ack`, no processing; same id from a different sender device → refuse.
4. Decryption:
   - known sender device: try the stored sessions in turn (for a pre-key message only the one with a matching session id);
   - otherwise, for a pre-key message: create an inbound session from the local Olm account. Success means the sender really holds that identity key (recorded as `new_session_key`).
   - otherwise refuse.
5. `Payload` decodes, and `payload.message_id == Sealed.message_id`.
6. If there is an `intro`: the bundle signature is valid, `H16(cert.device_pub) == sender_device`, `H16(cert.account_pub) == sender_account`, and `list_covers(intro.list, intro.bundle)`.

### 4.2 Link messages (`Content::Link`)
Processed only when the sender device is unknown and `sender_account` ≠ this account, and additionally:
- there is an intro and `new_session_key == intro.bundle.olm_identity`;
- this device has an unexpired link token equal to `link.token`;
- this device has no contacts and no other devices of its own;
- `link.cert` has a valid signature, `cert.device_pub == this device's key`, `cert.account_pub == intro.bundle.cert.account_pub`;
- `link.list` has a valid signature, belongs to the same account, and contains both this device and the sender device;
- `H16(cert.account_pub) == sender_account`.

On success: switch to the new account (device key and Olm keys unchanged; the
bundle is re-signed with the new cert), store the list, the primary device
(marked for re-introduction) and every entry of `link.devices` that verifies, and
introduce ourselves to them.

### 4.3 Authorization of ordinary messages
Let `account = sender_account`, `is_self = (account == this account)`, `row` =
the contact row of that account (the hidden self row for our own account).

| Case | Conditions |
|---|---|
| **Known device** | the stored account = `account`; with an intro, its cert's device_pub and account_pub must equal the stored cert's; for a new session, `new_session_key` must equal the Olm identity in the intro (or the stored one without an intro — the intro bundle is signed by the same device key, so a device may change its Olm keys); if a stored list exists, the device must be on it |
| **New device of a known account** | an intro is required; `new_session_key == intro.bundle.olm_identity`; the cert's account_pub = the known account key (for our own account, the local cert's account_pub); the device must be on the newer of the stored list and the intro list |
| **Unknown account** | an intro is required and the account is not our own; `new_session_key == intro.bundle.olm_identity`; intro.token must redeem a local invite token that is unexpired and not used by another account |
| Unknown device without an intro | refuse |

Content restrictions:
- `Text` and `File` must not come from one of our own devices;
- `SentText`, `SentFile`, `Contact`, `ContactRemoved` only from our own devices, and `Contact` / `ContactRemoved` must not point at our own account;
- `File` / `SentFile`: `size` ≤ 16 MiB, `chunks` = ⌈size / 48 KiB⌉, `name` already clean (§2.4); no earlier description of the same file;
- `FileChunk`: non-empty, ≤ 48 KiB, `index` < 342; once the description is known, `index` < `chunks` and the length is exactly that chunk's;
- `DeviceList`: its account_pub must equal the sender account key and its signature must be valid;
- `Link` is handled by §4.2 and always refused here;
- `Removed14` … `Removed29` are refused;
- `SeqState` only from a known device, and well formed (§8.3);

### 4.4 Applying (in the same transaction)
1. Unknown account: create the contact (name taken from the device name, keeping only alphanumerics and `-_`, at most 32 characters, with a suffix on collisions).
2. The intro list → `apply_device_list`; the intro bundle and routes → stored (routes only overwrite when newer).
3. Content:
   - `Routes`: update the sender device's address and mailboxes (when newer);
   - `DeviceList`: `apply_device_list`; if a new list of our own account no longer contains this device, emit a "this device was removed" event;
   - `Contact`: merge — the first 16 bytes of the account key must equal `account`; devices must pass the bundle signature check, belong to that account and be on its list; newly learned devices receive our introduction;
   - `ContactRemoved`: delete that contact and rotate our own routes (§5);
   - `File` / `SentFile`: store the description (chunks stored earlier beyond `chunks` are dropped); `FileChunk`: store the chunk.
   - `SeqState`: §8.5 (confirm, send again, answer `gone`) and §8.4 (`sent`, `gone`).
   - From an account blocked on this device (`blocked` table): `Text`, `File` and `FileChunk` are acknowledged but neither stored (beyond a bodiless record for de-duplication) nor shown; everything else is handled as usual.
4. Store the Olm session (and the updated Olm account) and the message (`SentText` and `SentFile` are stored as messages "sent by me" in that conversation; a `FileChunk` is stored without its data, only to recognize redeliveries).
   If this completed a file, check its hash and report it complete or corrupt.
   If bit 63 of `counter` is set, the sender device takes part in §8, and a sequenced message (`Text`, `SentText`, `File`, `SentFile`, `FileChunk`) records its number (§8.4), from blocked accounts too.
5. If the sender device was previously unknown: send back our routes (this also confirms the session).
6. If the device set of a contact (not our own account) changed: sync that contact to our other devices.

---

## 5. Routes and mailboxes

- Route versions come from an HLC tick and are always > 0; invites carry version 0, so any update overrides them.
- **Rotation** (`/rotate`, removing a contact, revoking a device, receiving `ContactRemoved`): a new mailbox per relay (old ones are marked retired), and in full mode a new onion key; the new routes are sent encrypted to every remaining contact device and to our other devices.
- Retired mailboxes are still read for 24 hours, then closed with `MailboxClose` and deleted locally.
- Relay side: `MailboxFetch` registers or renews a mailbox (30-day lease); deposits to unregistered or expired mailboxes are refused.
- Circuits: fetching, acking and closing one of our mailboxes uses a Tor circuit of its own (isolation key `fetch`, relay, mailbox_id); deposits use one circuit per target mailbox (`deposit`, relay, mailbox_id); direct connections one per address. Connections with different keys never share a circuit.
- A device we could not reach directly is sent to through its relay mailboxes (if it has any) for the next 5 minutes, without trying directly first.
- Messages to one device leave in order (by HLC): none is sent while an earlier one for the same device waits for its retry, and when a relay refuses a deposit, the ones after it are not deposited in that round. A device about to be linked thus always gets the `Link` (§4.2) before anything else of the account, which it would otherwise refuse as coming from a stranger.

## 6. Relay limits (defaults)

**Private relays** (`access = "code"`): `MailboxFetch` for a mailbox the relay
does not hold yet needs a connection that first sent `Access { code }` with the
relay's 128-bit code (compared in constant time); otherwise, or for a wrong
code, the relay answers `Error { "access code required or wrong" }` and closes
the connection. Deposits, fetches of existing mailboxes, acks and closes need
no code. Clients send their code for a relay before fetching; after a refusal
they stop using that relay until the user gives a new code. Codes are written
`sealtor-relay-code1:` + 32 hex digits.

| Item | Value |
|---|---|
| Concurrent connections | 1024 |
| Frame rate per connection | burst 500, 50/s |
| Deposit rate per mailbox | burst 300, 2/s |
| Single blob | 64 KiB |
| One fetch reply | 100 items, 192 KiB of blobs (at least one item) |
| Items per mailbox | 1000 |
| Bytes per mailbox | 32 MiB |
| Total memory | 256 MiB: half reserved for mailbox floors, half shared |
| Floor per mailbox (always available) | 32 KiB |
| Mailboxes | half the total memory / floor (4096 by default), at most 100,000 |
| Item lifetime | 7 days |
| Mailbox lease | 30 days |

Bytes beyond a mailbox's floor come from the shared half. Whoever registers many
mailboxes can use up the shared half and the free mailbox slots, but not the
floors of mailboxes registered before. The relay replies `mailbox full` or
`relay full`; the sender keeps the item in its outbox and retries. Operators set
`--max-total-mib`, `--max-mailbox-mib` and `--mailbox-floor-kib`.

Client onion listener: 32 concurrent connections; per connection burst 200, 20 envelopes/s.

## 7. Local storage

- SQLCipher 4 with a raw key (SQLCipher's built-in PBKDF2 is not used).
- Passphrase mode: Argon2id, desktop default m = 64 MiB, t = 3, p = 1; salt and parameters are stored in `sealtor.kdf` (not secret).
- Changing the passphrase: write `sealtor.kdf.new` → rekey → rename; a crash midway is recovered automatically on the next open.
- All writes are wrapped in SAVEPOINT transactions; a message and its Olm state commit or roll back together.
- Files (sent and received) are kept in the database, so they are encrypted at rest like messages; a saved copy is an ordinary file outside SealTor's control.
  Removing a contact deletes the files of that conversation.
- Databases from 0.3.x may still hold the persona and group tables (`personas`, `groups`, `group_*`) and the column `local_account.persona`. They are kept, so that a persona's data stays readable with an older release, but nothing reads them any more.

---

## 8. Conversation sequence and recovery

**Problem.** Once a copy sits in a relay mailbox, the sender stops retrying it
(`Relayed`, §5). The relay keeps it in memory only, for 7 days by default
(§6), and loses it on a restart. A recipient offline for longer, or behind a
restarted relay, never gets it, and neither side learns that it is missing.
`Payload.counter` cannot tell: it counts every message of the sending device,
to everyone, so a receiver always sees gaps.

**Goal.** A relay becomes a buffer, not the only copy. The sender keeps what
it sent until the recipient device confirms it, the receiver notices what is
missing, and either side can start recovery. Neither needs the other to be
online at the same time: everything below also travels through mailboxes.

### 8.1 Sequence numbers
- Each **pair of devices** (sender device S, recipient device R) has its own
  sequence, starting at 1. It matches the Olm session and the outbox, both per
  device pair. A device linked later starts new pairs at 1, so it never asks
  for what was sent before it existed.
- Sequenced: every message stored with kind `Text`, `File` or `FileChunk`,
  including `SentText` / `SentFile` to our own devices. Not sequenced: control
  messages (`Routes`, `DeviceList`, `Contact`, fast path, …), which carry state
  where the latest wins.
- The number is assigned when the outbox entry for R is created and never
  changes; a resent copy carries the same `message_id` and the same number.
- **On the wire** it reuses `Payload.counter`, so `Payload` keeps its shape and
  protocol version 6 stays: `counter = 2^63 | seq` for a sequenced message.
  Unsequenced messages keep the device-wide counter, whose bit 63 is never set.
  Clients without this design only store `counter`, so they are not affected.

### 8.2 Who takes part
- A device is **capable** once any of its messages had bit 63 set in `counter`,
  or it sent `SeqState`. Stored per contact device (and per own device).
- `SeqState` goes only to capable devices: an older client cannot decode it.
- A sender expects confirmations only from capable devices. Toward the others,
  §5 applies unchanged.

### 8.3 `SeqState`
A new `Content` variant, after placeholders for indexes 14–29 (§2.3):
```
SeqState {
  received: u64,                  every seq ≤ received from you arrived (0 = none)
  seen: u64,                      the highest seq from you that arrived
  missing: [(from, to)],          ranges above `received` known to be missing; ≤ 32 ranges
  sent: u64,                      the highest seq I sent you (lets you spot a lost tail)
  gone: [(from, to)],             ranges you asked for that I can no longer send; ≤ 32 ranges
}
```
Checks (§4.3): only from a known device; ranges start at 1 or above, are
non-empty, ascending and neither overlap nor touch; `seen` ≥ `received`,
`missing` above `received`, `gone` at most `sent`. Otherwise refuse.

### 8.4 Receiver (R, about sender device S)
- Keeps `received` (highest contiguous seq) and the seqs above it that arrived.
- A gap is a seq above `received` that has not arrived while a higher one has,
  or while `sent` from S's last `SeqState` is higher. Copies to one device leave
  in order (§5), but a direct copy can overtake a relayed one, so a gap counts
  only once it has lasted a whole fetch round and 2 minutes.
- **Sends `SeqState`** to S:
  - right before any other message it sends to S, whenever something is
    unconfirmed: it then takes no deposit of its own;
  - when a gap exists, after a random 30 s – 5 min, so two devices that are
    online catch up within minutes;
  - when only confirmations are due and nothing else goes to S, after a random
    10–30 min, at most one per pair in that time. The user can turn these
    standalone confirmations off (§8.6); gaps are reported either way.

  The random delay keeps "R fetched, then S's mailbox got a deposit" from
  being an exact pattern a relay could match. It protects little (an ordinary
  reply looks the same, and mailboxes on different relays show nothing to
  compare), so it is kept short.
- On `gone`: those seqs count as received, and the user sees "n messages from
  S could not be recovered".
- Blocked senders (§4.4) are confirmed like any other, so blocking stays
  invisible.

### 8.5 Sender (S, about recipient device R)
- Keeps `(R, seq, message_id)` for every sequenced copy until it is confirmed.
- On `SeqState`:
  - every seq ≤ `received`, and every seq up to `seen` that is not
    `missing`, is confirmed: the row is dropped, and the message becomes `Delivered` (✓ for
    the user, also through relays) as soon as one device of the contact
    confirmed it, as a direct `Ack` does today;
  - every seq in `missing` that S still holds is queued again (one still in
    the outbox is left alone): a new outbox entry, Olm-encrypted afresh (the
    old ciphertext may use message keys R already dropped). At most 500 per
    `SeqState`; the rest wait for the next one. Resent copies go to R's relay
    mailboxes only, never directly, so a direct path does not show that a copy
    is a resend; a device without mailboxes (Tor-only) gets them directly;
  - a seq in `missing` that S no longer holds (confirmed earlier, past the
    keep time, or its conversation deleted) is answered in `gone`;
  - if `seen` is below the highest seq S sent R, S sends R a `SeqState` soon
    (30 s – 5 min), so R learns `sent` and reports the tail it lacks.
- **Without any `SeqState`**: a copy that stays unconfirmed for 3 days (the
  *redeposit* time) is
  queued again as for `missing` (the outbox entry, and with it the old
  ciphertext, is gone once a relay took the copy), before the relay's 7-day
  lifetime ends. This covers a relay that restarted and a recipient that never
  writes back. It stops after 30 days (the *keep* time): the message stays
  `Relayed`, and the sender's next `SeqState` lists it in `gone` if R asks.
- The user may change both times: redeposit 1–6 days (it must stay below a
  relay's default item lifetime), keep 7–90 days.
- Removing a contact, revoking a device or a device list without R drops the
  state for R.

### 8.6 What it costs
- Relays see more deposits: resent copies, and `SeqState` when nothing else
  goes out (for a gap within minutes, for confirmations at most one per pair
  every 10–30 min). Its envelope looks like any other.
- The contact learns roughly when you were online, within minutes, as with a
  direct `Ack` today. Turning standalone confirmations off (§8.4) hides that
  unless you write back; your messages then show ✓ only once you reply, and
  copies the sender cannot see confirmed are redeposited after the redeposit
  time.
- The sender keeps unconfirmed messages and file data up to 30 days; they are
  already in its database (§7), so nothing new is stored in clear.

### 8.7 Storage (schema v15)
- `contact_devices.seq_next` (the next seq to that device) and
  `contact_devices.seq_capable`; our own other devices are contact devices too.
- `outbox.seq` (the copy's number, if sequenced) and `outbox.relay_only`
  (a resent copy).
- `seq_sent (target_device, seq, message_id, sent_at_ms, deposited_at_ms)`:
  unconfirmed copies. A direct `Ack` drops the row as a confirmation would.
- `seq_peer (device_id, received, above, head, dirty, report_due_ms,
  gap_since_ms, gone)`: what arrived from that device (`above`: the seqs past
  `received`, as ranges `a-b,c-d`), its last `sent`, whether something is to
  report and when, and the `gone` ranges to report to it.
- `seq_settings (name, value)`: `confirmations`, `redeposit_days`, `keep_days`.

The settings are `/delivery` in the TUI (`delivery_settings` /
`set_delivery` in the daemon protocol). After reporting a gap, R reports the
same gap again only after an hour, since S may be offline.

### 8.8 Decisions
- One device of the contact confirming a message is enough for `Delivered`
  (§8.5), as for a direct `Ack`.
- Resent copies go through relays only (§8.5).
- The redeposit (3 days) and keep (30 days) times are defaults the user may
  change (§8.5).
- `SeqState` waits only seconds to minutes (§8.4): the contacts are people the
  user chose, the delay hides little from relays, and a long one would defeat
  catching up while both are online.
