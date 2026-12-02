<h1 align="center">SealTor</h1>

<p align="center">
  End-to-end encrypted messenger built around Tor onion services, written in Rust.
</p>

<p align="center">
  <a href="https://github.com/Restatw/SealTor/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Restatw/SealTor/actions/workflows/ci.yml/badge.svg"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg"></a>
  <img alt="Rust 1.100" src="https://img.shields.io/badge/rust-1.100-orange.svg">
</p>

<p align="center"><b>English</b> | <a href="README.zh-TW.md">繁體中文</a></p>

> [!WARNING]
> SealTor has Tor onion services, end-to-end encryption and sealed sender, but it
> has **not been audited**. Do not rely on it for sensitive communication yet.

## Features

- **No servers that know you** — every device is a Tor onion service; peers talk directly over Tor. Optional relays only store sealed envelopes for offline devices.
- **End-to-end encryption** — Olm double ratchet (vodozemac) between every pair of devices, safety numbers to detect a man in the middle.
- **Metadata protection** — sealed-sender envelopes padded to fixed sizes: relays see neither sender, nor message id, nor length.
- **Invite-only contacts** — one-time invites (7 days, one account); strangers, removed contacts and impersonators are refused.
- **Files** — send files up to 16 MiB, end-to-end encrypted, directly or through relays; checked against their SHA-256 and kept encrypted until you save them.
- **Multi-device** — link devices with a short-lived code; the account key signs a versioned device list; messages and contacts sync across devices; lost devices can be revoked.
- **Recovery** — a 24-word recovery phrase restores the account on any device.
- **Encrypted storage** — SQLCipher with Argon2id, or a random key in the OS key store (Keychain, Credential Manager, Secret Service).
- **Cross-platform** — Linux, Windows and macOS binaries; the core also compiles for Android and iOS (mobile apps are planned and will ship through the app stores, not in releases here).
- **Verifiable** — reproducible Linux builds, fuzzing, a private-Tor-network end-to-end test, and a [threat model](docs/THREAT_MODEL.md) with per-rule tests.

## Quick start

### Install

Download a release from [Releases](https://github.com/Restatw/SealTor/releases) and check it against `SHA256SUMS`, or build from source:

```sh
cargo build --release -p sealtor-cli -p sealtor-tui -p sealtor-relay
# or, without a local Rust toolchain:
docker compose run --rm dev cargo build --release -p sealtor-cli -p sealtor-tui -p sealtor-relay
```

Binaries: `sealtor` (command line), `sealtor-tui` (terminal UI), `sealtor-relay` (mailbox relay).
The Linux build runs on glibc 2.35 or newer (Debian 12, Ubuntu 22.04 and later).

### Chat in the terminal UI

```sh
sealtor-tui --relay <relay.onion:7100>   # first run asks for a device name and passphrase
```

```
 SealTor   alice · primary  │  ● Tor  │  ● relay 1/1  │  unread carol(2)
   › /chat bob
   05:03 bob   hi!
   05:04 me    hello  ✓
╭ chat: bob ───────────────────────────────╮
│› message bob…                            │
╰──────────────────────────────────────────╯
```

1. Bob: `/invite` → a one-time invite (copied to the clipboard; click the underlined text to copy it again). Send it to Alice over a channel you trust.
2. Alice: `/add <invite> bob`.
3. Both: `/verify bob` (or `alice`) and compare the safety numbers in person or by call; if equal, `/verify bob ok`.
4. `/chat bob`, then just type. Press `/` for the command menu.
5. Files: `/file <path>` (or drop a file onto the window) sends one to the open chat; `/files` lists the conversation's files and `/save <n> [dest]` saves one (to `~/Downloads` by default, never overwriting).

Delivery marks: `◌ sending`, `✓ delivered`, `✉ in relay` (recipient offline), `✗ refused`.
Underlined text (invites, link codes, safety numbers, ids) is copied with a click; the mouse wheel scrolls, and selecting text needs Shift in most terminals.
The interface is in English or Traditional Chinese: `--lang en|zh-TW` (or `SEALTOR_LANG`), otherwise taken from the locale; `/lang` switches while running.
The TUI and the CLI share the same data directory. Logs go to `sealtor-tui.log` in the data directory.

### Or use the command line

```sh
sealtor init --name laptop               # add --keystore to keep the key in the OS key store
sealtor run --relay <relay.onion:7100>
```

| Command | Purpose |
|---|---|
| `/id` | your ids and a new one-time invite |
| `/add <invite> <name>` | add a contact |
| `/msg <name> <text>` | send a message (up to 16 KiB) |
| `/file <name> <path>`, `/files <name>`, `/save <name> <n> [dest]` | send, list and save files (up to 16 MiB) |
| `/history <name> [n]` | last n messages |
| `/contacts`, `/verify <name> [ok\|reset]`, `/remove <name>` | manage contacts |
| `/devices`, `/link [code]`, `/revoke <device>` | manage devices |
| `/recovery`, `/recover <24 words>` | recovery phrase |
| `/relay [add\|rm <addr>]`, `/rotate`, `/fetch` | routes and mailboxes |
| `/help`, `/quit` | |

Other subcommands: `sealtor passwd` (change the database passphrase),
`sealtor init --recover` (restore an account from its recovery phrase).

### Stay online in the background

```sh
sealtor daemon --relay <relay.onion:7100>   # unlocks once, keeps Tor and the onion service up
sealtor-tui                                 # attaches to the daemon: no passphrase, no Tor wait
```

While the daemon runs, your device stays reachable after the UI is closed, so messages arrive directly instead of waiting in a relay mailbox.
`sealtor-tui` attaches automatically when a daemon serves its data directory (`--attach` requires one, `--no-attach` refuses to).
One data directory is used by one process at a time: while the daemon runs, `sealtor run` and `sealtor-tui --no-attach` stop with "in use".

The daemon listens only locally and only for your user: on Unix the socket `<data dir>/sealtor.sock` (mode 0600, the peer's uid is checked), on Windows a named pipe whose ACL admits only your account.
Anything running as your user can use it, with full access to the account, just as it could read the unlocked database.
The protocol is one JSON object per line (see `crates/api/src/wire.rs`), so other front ends and scripts can use it too.

To start it with your session (systemd user service), unlock with the OS key store (`sealtor init --keystore`) or set `SEALTOR_PASSPHRASE`:

```ini
# ~/.config/systemd/user/sealtor.service
[Service]
ExecStart=%h/.local/bin/sealtor daemon --relay <relay.onion:7100>
Restart=on-failure

[Install]
WantedBy=default.target
```

`systemctl --user enable --now sealtor`; its log (network state only, never names or messages) is in `journalctl --user -u sealtor`.

### Fast path (optional, less private)

For contacts on the same network you can trade some privacy for speed: a direct QUIC connection, negotiated end-to-end encrypted over Tor.
Messages and files then go over it first and fall back to Tor on their own.
It is off by default, needs both sides to allow it, and shows your address to the contact.

```sh
/fast on                 # master switch (then each option: /fast lan on|off)
/fast connect bob        # offer it to bob; ⚡ in the header once it is open
/fast bob lan off        # per contact, within the global settings
```

Only the `lan` path exists so far; hole punching and relay forwarding are planned. See [docs/FAST_PATH.md](docs/FAST_PATH.md).

### Personas

A persona is a second account on the same device, kept apart from your main one: its own keys, contacts, messages and relay mailboxes, so the people you talk to through it cannot link it to you.
It is the base of group chats ([docs/GROUPS.md](docs/GROUPS.md)), and works for one-to-one chats already.

```sh
/persona new club        # a new persona, with mailboxes on your relays
/persona use club        # switch: invites, contacts and chats are now the persona's
/persona use main        # back to your main account
/persona delete club     # erases it for good (asks you to confirm)
```

A persona uses relay mailboxes only and never the fast path. It has its own Tor circuits, fetches on its own random schedule (every 10–15 s, never together with your other accounts) and shows others only whole minutes, so a relay cannot tie personas together by timing as easily.
The daemon and the TUI keep every persona online; messages for the account you are not looking at show up as a count in the header.
A persona made on one of your devices appears on the others by itself (they must run the daemon or the TUI), and deleting it on one deletes it everywhere.

### Groups

Every group gets its own persona, so the members never learn your real account, and relays see only one-to-one messages ([docs/GROUPS.md](docs/GROUPS.md)). Up to 50 members; text and files.

```sh
/group new ann Book club          # start a group as "ann" (a new persona; you are its admin)
                                  #   --mode relay|mixed|tor (default relay), --relay <addr>,… (your persona's relays)
/group invite 5                   # an invite for 5 people (add "manual" to approve each)
/group join <code> bob            # join as "bob" (a new persona; an admin lets you in)
/group                            # members, admins, mutes; symbols next to names are key fingerprints
/group mute bob 60 · /group remove bob · /group approve dee · /group leave    # see /group help
/group admin bob · /group demote bob   # admins act only on members who joined after them
/group takeover                   # every admin gone: the most senior member takes over after 30 quiet days
/group fork ann New club          # a new group; its invite goes privately to this group's members
/block bob                        # drop bob's messages on this device (he cannot tell)
```

A group is a conversation like a contact: `/chat #club` (the persona's label) opens it from any account, and what you type there goes to every member as that persona. The input box shows the name you write as, in magenta; `/file`, `/files` and `/save` there work on the group's files. Unread group messages are counted in the header as `#club(n)`. Each copy is sent on its own, so a relay sees the same as for one-to-one messages.
A group's transport is chosen when it is made: **relay** (members never see when you are online), **mixed** (directly between members who are both online, through relays otherwise; `/group direct off` keeps your onion off) or **tor** (no relay at all, but only members online at the same time can talk). Joining a group with direct connections asks you to confirm.

### Run a relay

```sh
sudo sealtor-relay init        # onion key, /etc/sealtor-relay/relay.toml, and a hardened systemd service
sudo sealtor-relay status      # address, health, memory use, refusals, warnings
sudo sealtor-relay monitor     # the management screen (below)
sudo sealtor-relay reload      # apply edited limits in relay.toml without a restart (or: systemctl reload sealtor-relay)
journalctl -u sealtor-relay -f
```

`init` asks two questions (directory, memory) and prints the relay address to give your users; `-y` accepts the defaults.
As root on a systemd machine it installs `sealtor-relay.service`: the key is passed as a credential, state lives in `/run/sealtor-relay` (tmpfs), the service runs as a throw-away user without swap or core dumps.
Without root it only writes the key and config to `~/.config/sealtor-relay`; start the relay with `sealtor-relay run`.

Mailboxes live in memory only; nothing is written to disk. Settings are in `relay.toml` (the command line wins, see `sealtor-relay run --help`):
`max_total_mib` (default 256) — half is reserved so that every mailbox can always hold `mailbox_floor_kib` (default 32), which also sets how many mailboxes the relay accepts; one mailbox holds at most `max_mailbox_mib` (default 32).
Without a subcommand the relay runs with the given options, as before (used by the Docker image).
`status`, `monitor` and `reload` talk to the running relay through `admin.sock` in its state directory: a Unix socket only the relay's user and root can open, never reachable over the network, answering with aggregate numbers only (never a mailbox id). To manage a relay on a server, run them there: `ssh -t server sudo sealtor-relay monitor`.

`monitor` has five tabs (keys `1`–`5`):

| Tab | Shows | Keys |
|---|---|---|
| Overview | health (onion service, reachable from outside, access), warnings (no tmpfs, swap, nearly full, refusals), use, the day's activity | `t` self-test, `a` copy the address |
| Traffic | deposits, fetches, refusals and connections, five minutes at a time | `h` last hour / last day |
| Settings | the limits, running and in `relay.toml`, and what needs a restart | `↑↓` `Enter`: change one in the file and reload |
| Access | open or private, the access code, wrong codes | `p` private/open, `n` new code, `v` show, `c` copy (asks first) |
| Log | recent warnings and notices | `↑↓` `PgUp` `PgDn` |

The **self-test** goes out through Tor and back to the relay's own address on a fresh circuit, the way clients reach it, and asks something that changes nothing. The relay keeps the traffic history (24 hours, five-minute steps) and the last 200 log lines in memory only. Changes to `relay.toml` keep its comments, and are checked as the relay would read them before the file is replaced.

**A private relay** opens mailboxes only for people with its access code (anyone can still deposit into a mailbox that exists, or contacts could not write to its owner):

```sh
sudo sealtor-relay code        # shows the access code (made on first use); --rotate makes a new one
# relay.toml: access = "code", then
sudo sealtor-relay reload
```

The code is 128 random bits, so guessing it is hopeless; a wrong one closes the connection, and `status` counts the refusals. One code is shared by everyone you give it to, on purpose: with a code per person, the operator could tell which mailboxes (main account and personas) belong to the same person. Users add the relay with `/relay add <addr> <code>`; after `--rotate`, mailboxes already open keep working and people who need a new mailbox (for example after a restart) are asked for the new code (`/relay code <addr> <code>`). A group invite carries the codes of the private relays it suggests.

## How it works

```
AccountKey (primary device only) ─signs─► DeviceList v{n} = [laptop, phone, …]
                                 └signs─► DeviceCert (each device) ─► DeviceKey ─signs─► DeviceBundle (Olm keys)

send ─► peer has an address? ─yes─► direct over Tor ─► ACK ─► delivered
             │                         │ failed
             no                        ▼
             └────────────► deposit in every relay mailbox of the peer ─► relayed
                                       │ all failed
                                       ▼
                               stays in the outbox, exponential backoff
```

- Each message is encrypted once with Olm, wrapped in a sealed-sender envelope (X25519 + HKDF + ChaCha20-Poly1305) padded to 1 / 4 / 16 / 64 KiB, and stored in the outbox; retries resend the same bytes.
- Invites carry no onion address when you have a mailbox; addresses are only sent to accepted contacts, encrypted.
- Removing a contact or revoking a device rotates your onion address and mailboxes; the new ones go to everyone else, encrypted.
- Mailbox id = hash of a fetch secret: contacts can deposit, only you can fetch. A relay registers a mailbox only when its owner fetches, and keeps items for at most 7 days.

Full details: [protocol specification](docs/PROTOCOL.md) · [threat model](docs/THREAT_MODEL.md) · [audit preparation](docs/AUDIT.md).

## Project layout

```
crates/
  proto/      wire format: Frame / Envelope / Sealed / Routes, length-prefixed postcard (protocol v6); token bucket
  crypto/     account / device keys, DeviceCert, DeviceBundle, signed DeviceList, Olm (vodozemac),
              sealed-sender envelope, safety numbers, recovery phrase
  transport/  Transport trait; TcpTransport (development), ArtiTransport (Tor, feature `tor`), LazyTransport
  storage/    SQLCipher database and migrations
  platform/   platform specifics: data directory, key store, process hardening
  core/       cross-platform core: command API, event stream, start / pause / resume lifecycle
  api/        client API for every front end: in process, or through `sealtor daemon`'s local socket
  app/        startup shared by desktop front ends: passphrase / key store, Tor bootstrap, network start
  cli/        `sealtor` command-line client
  tui/        `sealtor-tui` terminal UI (ratatui)
  relay/      `sealtor-relay` memory-only mailbox relay
  ffi/        mobile library (.so / .a, with Tor); to be bound with UniFFI for Kotlin / Swift
docs/         protocol, threat model, audit preparation (English and 繁體中文)
fuzz/         cargo-fuzz targets
docker/       development, cross-compilation, fuzzing, reproducible-build and Tor test images
third_party/  vendored sysinfo with one iOS fix (see third_party/README.md)
```

## Development

Everything runs in Docker; no local Rust toolchain is needed. The compiler is pinned in `rust-toolchain.toml`.

```sh
docker compose run --rm dev cargo test --workspace
docker compose run --rm dev cargo clippy --workspace --all-targets --features sealtor-core/fuzzing -- -D warnings
docker compose run --rm dev cargo fmt --all
```

| Check | Command |
|---|---|
| Fuzzing (nightly cargo-fuzz; 60 s per target by default) | `docker compose --profile fuzz run --rm fuzz [seconds]` |
| End-to-end on a private Tor network ([chutney](https://gitlab.torproject.org/tpo/core/chutney)) | `docker compose --profile e2e run --rm e2e` |
| Reproducible release build (prints `SHA256SUMS`) | `docker compose --profile repro run --rm repro` |
| Dependency advisories, licenses, sources | `cargo deny check` |
| Long-running test on public Tor | `SOAK_RELAY=<relay.onion:7100> docker compose --profile soak up -d soak` |

### Local demo network

```sh
docker compose up -d --build relay client-a client-b     # plain TCP between containers, NOT anonymous
docker attach sealtor-client-b                           # /id, copy the invite (detach: Ctrl-P Ctrl-Q)
docker attach sealtor-client-a                           # /add <invite> bob, then /msg bob hi
```

Over the public Tor network instead:

```sh
docker/tor-setup.sh      # once: relay onion key in dev-secrets/, RELAY_ONION in .env
docker compose -f docker-compose.yml -f docker-compose.tor.yml up -d --build relay client-a client-b
```

The first Tor bootstrap takes 30–60 s; a new onion service needs another 30–60 s before it is reachable.

### Cross-platform builds

| Platform | Output | How |
|---|---|---|
| Linux x86_64 | `sealtor`, `sealtor-tui`, `sealtor-relay` | `cargo build --release` or Docker |
| Windows x86_64 | `.exe` of the above | CI (MSVC); locally `docker compose --profile cross run --rm cross docker/cross/build.sh windows` (MinGW) |
| macOS | same as Linux | CI (macOS runner) |
| Android (compile check only, not released) | `libsealtor_ffi.so` (arm64-v8a, x86_64) | CI; locally `docker compose --profile cross run --rm cross docker/cross/build.sh android` |
| iOS (compile check only, not released) | `libsealtor_ffi.a` (device, simulator) | CI (macOS runner) |

### Continuous integration

| When | What runs |
|---|---|
| Push to `main`, pull request into `main` | fmt, clippy, tests, dependency check |
| Weekly | + chutney e2e, fuzzing |
| `v*` tag | everything (five-platform and reproducible builds), then a GitHub Release with archives and `SHA256SUMS` |
| Manual (Actions → Run workflow) | everything except the release |

### Local data files

| File | Content |
|---|---|
| `sealtor.db` | SQLCipher database (key = Argon2id(passphrase, salt), or from the OS key store) |
| `sealtor.kdf` | Argon2id parameters and salt (not secret) |
| `sealtor.keystore` | present when the key is in the OS key store; holds the entry name |
| `sealtor-tui.log` | TUI log |
| `sealtor.lock` | locked while a process has the account open |
| `sealtor.sock` | `sealtor daemon`'s local socket (Unix), while it runs |
| `personas/<id>/` | one data directory per persona (its own `sealtor.db`; the key is in the main database) |

## Status and roadmap

All milestones M1–M7 are done: CLI messaging, Argon2id and passphrase change,
relay mailboxes, Arti onion services, invites and Olm E2EE, multi-device,
sealed sender and rate limits, private-Tor e2e tests and five-platform CI, plus
a terminal UI. See [CHANGELOG.md](CHANGELOG.md).

Next:

- an independent security audit;
- Android and iOS app shells (UniFFI bindings, platform key stores, background fetch);
- onion client authorization once it is stable in Arti;
- reproducible builds for more platforms;
- group chats where every group gets its own disposable identity and relays see only one-to-one traffic (design: [docs/GROUPS.md](docs/GROUPS.md)).

## Contributing and security

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in this
project by you, as defined in the Apache-2.0 license, shall be dual licensed as
above, without any additional terms or conditions.
