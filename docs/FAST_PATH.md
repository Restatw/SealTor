# Fast Path (design)

**English** | [繁體中文](zh-TW/FAST_PATH.md)

> An opt-in way to trade some privacy for speed (large files, streaming)
> between contacts who both agree to it. Identity, invites, keys and all
> negotiation stay on Tor.
>
> **Status:** phase 1 is implemented (settings, negotiation over Tor, pinned
> QUIC, the `lan` path). Messages and files to a contact with an open fast
> path go over it first. The other paths are planned (§7).

## 1. Goal and non-goals

- **Goal:** let two contacts move already end-to-end encrypted data over a faster path than Tor: direct over the LAN or a hole-punched UDP connection, or through a relay over the clear internet. If the fast path fails, fall back to onion direct, then to relay mailboxes. This is the delivery order we already have, with one more step in front.
- **Not a goal:** speed for strangers. Adding contacts, device linking, revocation and invites never use the fast path.
- **Not a goal:** hiding IP addresses on the fast path. Whoever is on it sees them, and the UI says so (§5).

## 2. Paths

| Path | Who learns your IP | Needs |
|---|---|---|
| `lan` | the contact (a LAN address) | same network |
| `upnp` | the contact | the router allows UPnP / NAT-PMP / PCP |
| `direct` | the contact and network observers | STUN, then hole punching |
| `relayed` | the relay operator (who also learns who talks to whom, when and how much) | a relay with forwarding enabled |
| onion direct, mailbox | nobody (Tor) | today's behaviour |

On every path the data is the same Olm-sealed envelopes as today, inside QUIC.
Each QUIC connection uses a one-time self-signed certificate. Its fingerprint is pinned in the Tor-side negotiation, so a STUN server or a relay cannot impersonate the contact.

## 3. Settings

### 3.1 Client: a global switch, then per-option switches

```toml
[fast]
enabled = false          # the master switch; off = exactly today's behaviour
lan = true               # each option only matters while `enabled`
upnp = false
direct = true
relayed = true
public_stun = false      # also ask public STUN servers (they see your IP), not only our relays
stun_servers = ["stun.l.google.com:19302"]
```

### 3.2 Per contact (later also per group / channel)

- Each option is `inherit` (default), `on` or `off`.
- **The global setting is a ceiling.** A per-contact `on` takes effect only if the master switch and that option are on globally. With the master switch off, per-contact settings have no effect, and the UI greys them out.

### 3.3 What is used

```
mine(contact, opt)  = global.enabled ∧ global.opt ∧ (contact.opt ≠ off)
usable(opt)         = mine(contact, opt) ∧ theirs(me, opt)
```

- Both sides must allow an option, because every path exposes both IP addresses (to each other, or both to the relay).
- Neither side learns the other's settings beyond what the answer reveals: a contact who does not allow a path just leaves it out of their answer.

### 3.4 Relay: operator-wide settings

```toml
[fast]
stun = false                 # answer STUN on udp/3478 (clear internet)
relay = false                # forward QUIC between two clients
public_address = "203.0.113.7"
max_relay_mbit = 50          # total forwarding bandwidth
per_client_mib_per_day = 2048
```

- Clients learn a relay's fast-path capabilities and clear-net address by asking over its onion connection, through a new frame. Nothing is published anywhere else.
- Forwarding needs a short-lived token. The client gets it over the onion connection from a relay where it holds a mailbox, so the relay is not an open proxy.

## 4. Negotiation (over Tor, on demand)

1. A needs speed, for example to send a large file. A sends B an encrypted control message `FastOffer { session, candidates, cert_fingerprint, options, expires }` that only B can read.
2. B checks its own effective settings for A. B replies with `FastAnswer` listing its own candidates, limited to the options both allow, or with `FastDecline`.
3. Both sides try their candidates at the same time and keep the first QUIC connection that authenticates. Tor latency is fine here because the negotiation happens once per session.
4. The session expires (for example after 10 minutes idle). A new transfer negotiates again.

IP addresses only ever go into an offer or answer to one contact. They never go into `Routes`, which every contact receives.

## 5. Fallback and UI

- **Order per transfer:** `lan` → `upnp` / `direct` → `relayed` → onion direct → relay mailbox. A failure moves down at once. Moving back up happens in the background, and only to paths that are already allowed.
- **The UI always shows the path in use**, for example:
  - `⚡ direct (bob sees your IP)`
  - `⇄ via relay X (the relay sees both IPs)`
  - `🧅 Tor`
- Text messages keep going over Tor unless the user turns on "use the fast path for messages too".

## 6. Threat model changes (to add to THREAT_MODEL.md when implemented)

- **`direct`, `lan`, `upnp`:** the contact and network observers learn both IP addresses and the timing of the traffic.
- **`relayed`:** the relay operator learns both IP addresses, when the two talk and how much. Today's relays do not even learn a depositor's IP.
- **`public_stun`:** the STUN provider learns your IP and when you use the fast path.
- **Unchanged:**
  - message content and integrity (Olm);
  - who may add you (invites);
  - device trust (signed device lists);
  - everything for contacts with whom the fast path is off.

## 7. Phases

| Phase | Scope |
|---|---|
| 1 | Settings (global, per contact) and storage. `FastOffer` / `FastAnswer` over Tor. QUIC transport with pinned certificates. `lan` candidates only. |
| 2 | File transfer on the fast path, with fallback to Tor. |
| 3 | Relay STUN, public STUN (opt-in), hole punching (`direct`). |
| 4 | Relay forwarding (`relayed`), tokens, quotas. |
| 5 | UPnP / NAT-PMP / PCP. A streaming API for later calls and media. |

**Implementation choice:** first spend a day or two trying out iroh (QUIC, hole punching and relay servers). Use it only if its own discovery can be switched off entirely and its relay can live inside `sealtor-relay`. Otherwise build on `quinn` with a minimal ICE, because the negotiation channel already exists.
