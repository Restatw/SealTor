# SealTor Protocol Specification (protocol v6, database schema v13)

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
  PersonaAdd { persona_id, account, label } ┐
  PersonaLinkCode { persona_id, code }      │ personas (GROUPS.md §3); only between devices
  PersonaRemoved { persona_id }             │ of a main account, never in a persona
  PersonaHello                              ┘
  GroupRoster(Roster)                       ┐
  GroupRosterRequest { group_id, from_version }
  GroupJoin { group_id, name }              │
  GroupWelcome { roster, cards: [Card] }    │ groups (§8); only between personas
  GroupCards { group_id, cards: [Card] }    │
  GroupHello { group_id }                   │
  GroupText { group_id, roster: RosterRef, seq, text }
  GroupLeave(Leave)                         │
  GroupFile { group_id, roster, seq, file } │
  GroupOffer { group_id, name, code }       │
  GroupProposal(Proposal)                   │
  GroupBallot(Ballot)                       ┘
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
- `PersonaAdd`, `PersonaLinkCode`, `PersonaRemoved`, `PersonaHello` only from our own devices and only when this account is not a persona; `PersonaAdd.label` 1–32 characters without control characters or surrounding spaces; `PersonaLinkCode.code` at most 8 KiB.

### 4.4 Applying (in the same transaction)
1. Unknown account: create the contact (name taken from the device name, keeping only alphanumerics and `-_`, at most 32 characters, with a suffix on collisions).
2. The intro list → `apply_device_list`; the intro bundle and routes → stored (routes only overwrite when newer).
3. Content:
   - `Routes`: update the sender device's address and mailboxes (when newer);
   - `DeviceList`: `apply_device_list`; if a new list of our own account no longer contains this device, emit a "this device was removed" event;
   - `Contact`: merge — the first 16 bytes of the account key must equal `account`; devices must pass the bundle signature check, belong to that account and be on its list; newly learned devices receive our introduction;
   - `ContactRemoved`: delete that contact and rotate our own routes (§5);
   - `PersonaAdd`: unless the persona is known, record it (a new random database key, the account it will be linked into, the sending device; the label gets ` 2`, ` 3`, … if taken). Whoever opens the personas then creates its database, opens it and sends the sending device a `PersonaLinkCode` from it, valid 7 days and never shown;
   - `PersonaLinkCode`: only for a persona created on this device and not deleted; the code is kept in memory for whoever opens the personas, which enters it into the persona with the ordinary link flow (§4.2);
   - `PersonaRemoved`: mark the persona deleted; it is erased once closed (at the latest on the next start);
   - `PersonaHello`: send the sending device a `PersonaAdd` for every persona created on this device;
   - `File` / `SentFile`: store the description (chunks stored earlier beyond `chunks` are dropped); `FileChunk`: store the chunk.
   - From an account blocked on this device (`blocked` table): `Text`, `File`, `FileChunk` and `GroupText` are acknowledged but neither stored (beyond a bodiless record for de-duplication) nor shown; everything else is handled as usual.
4. Store the Olm session (and the updated Olm account) and the message (`SentText` and `SentFile` are stored as messages "sent by me" in that conversation; a `FileChunk` is stored without its data, only to recognize redeliveries).
   If this completed a file, check its hash and report it complete or corrupt.
5. If the sender device was previously unknown: send back our routes (this also confirms the session).
6. If the device set of a contact (not our own account) changed: sync that contact to our other devices.
7. A device that has just been linked (§4.2) into a main account sends `PersonaHello` to the account's other devices.

---

## 5. Routes and mailboxes

- Route versions come from an HLC tick and are always > 0; invites carry version 0, so any update overrides them.
- **Rotation** (`/rotate`, removing a contact, revoking a device, receiving `ContactRemoved`): a new mailbox per relay (old ones are marked retired), and in full mode a new onion key; the new routes are sent encrypted to every remaining contact device and to our other devices.
- Retired mailboxes are still read for 24 hours, then closed with `MailboxClose` and deleted locally.
- Relay side: `MailboxFetch` registers or renews a mailbox (30-day lease); deposits to unregistered or expired mailboxes are refused.
- Circuits: fetching, acking and closing one of our mailboxes uses a Tor circuit of its own (isolation key `fetch`, relay, mailbox_id); deposits use one circuit per target mailbox (`deposit`, relay, mailbox_id); direct connections one per address. Connections with different keys never share a circuit.
- A device we could not reach directly is sent to through its relay mailboxes (if it has any) for the next 5 minutes, without trying directly first.
- Messages to one device leave in order (by HLC): none is sent while an earlier one for the same device waits for its retry, and when a relay refuses a deposit, the ones after it are not deposited in that round. A device about to be linked thus always gets the `Link` (§4.2) before anything else of the account, which it would otherwise refuse as coming from a stranger.
- Personas (GROUPS.md §3) deposit over one circuit per relay (`persona-deposit`, persona account id, relay) instead of one per target mailbox; fetching is as above. They have no onion address and no fast path, fetch every 1–3 minutes at random (first fetch after a random 0–60 s), and give every new outbox row a random first-attempt delay of 0–30 s.
- In a persona's `Payload`, `sent_at_ms` is rounded down to the minute and `hlc` is `(that minute << 16) | (counter & 0xffff)`.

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
- Personas: each is a data directory `personas/<hex id>/` with its own database, opened with a random 32-byte raw key. The main database keeps `(persona_id, label, db_key)` in the table `personas`; a persona's database is marked `persona = 1` and refuses to manage personas itself. Deleting a persona removes its row and its directory (only while it is closed).
- Groups (§8), in the persona's database: `groups` (state: joining, member, left), `group_rosters` (every version), `group_invites` and `group_invite_uses`, `group_requests` (manual joins), `group_leaves` (until the roster drops the member).

---

## 8. Groups (personas only; model and rules in GROUPS.md)

A group lives in a persona; the persona's contacts are the other members.
Signed statements use the persona's account key, so only the device that
created or joined with the persona signs (invites, admin changes, leaving).

```
Roster      { body: RosterBody, proof: Admin { signer: account key, signature } }
RosterBody  { group_id, version, at (minutes), name, members: [Member] (1–50, joining order), policy, departures: [Leave] }
Member      { account key, name (1–32 chars), role: Admin|Member, since, muted_until, suspended: Option<{ by, at }> }
Leave       { group_id, account, at, signature }        signed "sealtor-group-leave-v1" ‖ group_id ‖ account ‖ BE64(at)
signed      "sealtor-roster-v1" ‖ group_id ‖ BE64(version) ‖ postcard(body)
GroupInvite { group_id, name, invite: Invite, max_uses (1–50), expires_at_ms (≤ 7 days), manual, signature }
            code "sealtor-group1:" + base64url(postcard), signed "sealtor-group-invite-v1" ‖ postcard(fields) by the invite's account
Card        { list: DeviceList, devices: [DeviceInfo] }
```

**Version 1** has the creator alone, as admin, signed by it. **The first
roster of a newcomer** (in `GroupWelcome`) must be well formed, signed by one
of its admins and list the newcomer. **Every later version** n+1 is accepted
only if (GROUPS.md §5.1–5.2): an admin of version n signed it; `at` is not
earlier than n's and at most 60 minutes ahead of the local clock; the policy is
unchanged; members kept are in their old order and before any newcomer;
newcomers are plain members with nothing set; nobody's name, role or `since`
changed; mutes (at most 24 hours ahead) and suspensions (by the signer, at
`at`) change only for plain members ranked after the signer, with at most
`admin_removals_per_day` suspensions by the signer in the last 24 hours; and a
member is dropped only with its valid `Leave` in `departures` or a week after
its suspension. A version with a gap is not applied: the receiver asks the
sender with `GroupRosterRequest`. Two different versions with the same number:
the lower SHA-256 wins.

Receiver rules (refused otherwise, before any write):

| Content | Accepted when |
|---|---|
| `GroupRoster` | for our group (also from our own devices; a device without the group takes it as its first roster if it lists us) |
| `GroupRosterRequest` | from a member; answered with up to 20 later versions |
| `GroupJoin { name }` | we are an admin and a member, the sender redeemed one of our group invites, the name is valid. Automatic invites: we add the sender to the roster (name made unique), send the members its `Card` (`GroupCards`) and the sender the roster and the members' cards (`GroupWelcome`, 8 cards per message). Manual: kept until an admin approves |
| `GroupWelcome` | while joining, from the account we joined through; once a member, from an admin |
| `GroupCards`, `GroupHello` | from a member |
| `GroupText { roster: RosterRef, text }` | we are a member; the sender is a member, not suspended, not leaving, not muted; text ≤ 16 KiB. A newer or different `RosterRef` makes us ask the sender for its roster |
| `GroupFile { roster, file }` | as `GroupText`, and `file.size` ≤ the policy's `file_max_mib`; its chunks are ordinary `FileChunk`s of the sender's account, and the file belongs to the group's conversation |
| `GroupOffer { name, code }` | from a member, while we are one; `code` (≤ 8 KiB) is a valid group invite. Shown to the user, who may join that group with a new persona |
| `GroupLeave(Leave)` | the signature is valid and the leave is the sender's own. An admin that can sign drops the member at once |

**New authorization case** (§4.3): a persona accepts an unknown account that
redeems one of its group invites (each token counts accounts up to
`max_uses`), or that is a member of its group's roster and not suspended. Such
a contact is named as in the roster. Members open sessions both ways: the
newcomer says `GroupHello` to every card in the `Welcome`, and every member to
the newcomer's card, so whichever arrives after the receiver has the roster
opens it.

**Transport** (`Policy.transport`, GROUPS.md §8.1): `relay` (default),
`mixed` or `tor`, set in version 1 and never changed by an admin. A persona runs
an onion service for its group when the transport is `tor`, or `mixed` and the
member has not switched it off; otherwise it has none, and its routes carry no
address. Invites carry the transport and, as suggestions, the inviting
persona's relays; an invite of a `relay` group never carries an onion address.
A persona of a `tor` group has no mailboxes.

**Sending:** a group message is one message row whose conversation key is the
group id, with an outbox entry for every device of every member that receives
messages and for our own other devices (`SentText { peer: group_id }`). Each
copy is encrypted and sealed on its own and, from a persona, sent after its own
random delay.

**Housekeeping:** after a roster is applied, contacts of the persona that are
not in it (and not waiting for approval) are removed. A failure while applying
a group message is rolled back and reported; it never blocks the mailbox.

**Votes** (GROUPS.md §6):

```
Proposal    { group_id, base_version, motion, proposer, created_at (minutes), signature }
            signed "sealtor-group-proposal-v1" ‖ postcard(fields); deadline = created_at + 7 days, counted from deadline + 1 day
Motion      = promote | demote | remove | reinstate { member } | rename { name } | policy { policy }
Ballot      { proposal (its SHA-256), voter, veto, signature }   signed "sealtor-group-ballot-v1" ‖ proposal ‖ voter ‖ veto
Certificate { proposal, votes: [yes Ballot] }
Proof       = … | Vote(Certificate) | Freeze(Certificate)
RosterBody  … frozen: [{ admin, until, proposal }]
```

- The electorate is the base roster's members who joined at least
  `vote_wait_hours` before `created_at`, suspended members included. A
  proposal passes with ⌈2/3⌉ of it in yes votes, ⌈5/6⌉ if a veto is known (by
  a member of the electorate who joined before the proposer, not the member it
  is about). A member has one open proposal at a time; a suspended member
  proposes only its own reinstatement or against the admin who suspended it.
- `GroupProposal` and `GroupBallot` go to every member, suspended ones too, and
  are accepted from members only (a veto may be forwarded by anyone; a yes vote
  only from its voter). Each client stores them and counts after every change
  and every mailbox round.
- **Vote:** from `closes` on, a client counting enough yes votes publishes
  version n+1 = the current roster with the motion applied (and the proposal's
  freeze, if any, removed), nothing else; receivers check it against the base
  roster and the vetoes they know, and send those vetoes on when they refuse it.
- **Freeze:** while the vote is open, ⌈1/3⌉ yes votes on demoting or removing
  an admin let anyone publish version n+1 = the current roster with that admin
  frozen until `closes` and its suspensions made since the base roster lifted.
  Rosters signed by a frozen admin are refused; admin rosters carry the
  running freezes unchanged.
