# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) (before 1.0, minor versions may
break compatibility).

## [Unreleased]

**Upgrading from 0.3.0:** groups made with 0.3.0 cannot be carried over (their rosters had votes and suspensions). Upgrading removes them from their personas, keeping their messages; delete those personas (`/persona delete`) and make the groups again. Every member needs this version: 0.3.0 and this version do not see each other's groups or invites (`sealtor-group2:` now). Database schema v14.

### Changed
- Groups are simpler (docs/GROUPS.md §5–§6): no votes. Admins mute, remove, promote and demote members who joined after them (admins too), and rename the group; the settings (transport, file limit) are fixed when the group is made. When every admin is gone, the earliest member who is not an admin can make itself one once the group has been unchanged for 30 days (the next one after 60, and so on): `/group takeover`, with the date shown in `/group`. It ranks after the admins already there, so it can do nothing to them. Against an abusive admin, `/group fork` starts a new group with the other members. New TUI commands `/group admin <name>` and `/group demote <name>`; `/group remove` removes at once, and the removed member's persona learns it and leaves.
- Personas no longer slow messages down: copies are sent at once (no random 0–30 s delay: deposits of a persona share a circuit per relay, so the delay hid little) and personas fetch every 10–15 s on their own random schedule instead of every 1–3 minutes, so group messages arrive as fast as one-to-one ones. `Api::focus` and the daemon's `Focus` request are gone. docs/GROUPS.md §3 and §9 state what a relay can now see.
- TUI: groups are conversations like contacts. `/chat #<persona label>` opens a group from any account and writes to it as its persona, without switching to it (`/persona use` stays for the persona's own contacts and settings). The input box names the persona and name you write as, in magenta, and moving between a group and another conversation says who speaks now. Group messages arriving elsewhere are shown with the group's name and counted as `#label(n)`; `/file`, `/files` and `/save` in a group conversation use the group's files.

### Added
- Relay: `sealtor-relay monitor` is a management screen with five tabs. **Overview:** the onion service's state (from Arti), a self-test that reaches the relay from outside through Tor the way clients do (`t`), warnings (state not on tmpfs, swap on for the relay, nearly full, refusals), use and the day's activity. **Traffic:** deposits, fetches, refusals and connections over the last hour or day, five minutes at a time. **Settings:** the limits, running and in `relay.toml`, changed in place (comments kept, checked before the file is replaced) and reloaded. **Access:** make the relay private or open, show, copy or replace the access code. **Log:** recent warnings and notices. The relay keeps that history (24 hours) and the last 200 log lines in memory only, aggregate numbers only; the admin socket gains `history`, `logs` and `selftest`. `sealtor-relay status` shows the onion state, the self-test and the warnings too.

### Removed
- Group votes, vetoes, freezes, suspensions and appeals (`/group propose`, `/group vote`, `/group proposals`, `/group reinstate`), and the group policy fields for them. They were the most complex part of groups and most groups never need them; docs/GROUPS.md §6 explains.
- Reports of missing group messages: one-to-one messages have none either, and a missing message could not be recovered anyway.

### Fixed
- A member removed from a group never learned it: its contact was deleted, with the roster still waiting to be sent to it, in the same step. Contacts with something still to send now stay until the next change.

## [0.3.0] - 2026-12-02

### Added

- `sealtor daemon`: keeps the account online in the background and serves it to front ends through a local socket (Unix: `<data dir>/sealtor.sock`, mode 0600, peer uid checked; Windows: a named pipe for the current user only).
  `sealtor-tui` attaches to it automatically (no passphrase, no Tor start-up, the device stays reachable after the UI closes); `--attach` / `--no-attach` force either way.
  The protocol is one JSON object per line, so other front ends and scripts can use it.
- New crate `sealtor-api`: the client API shared by every front end, in process or through the daemon.
- TUI in English as well as Traditional Chinese: `--lang en|zh-TW` / `SEALTOR_LANG`, otherwise from the locale; `/lang` switches while running.
- TUI: a click on underlined text (invites, link codes, safety numbers, ids) copies it; the mouse wheel scrolls. The recovery phrase is never copyable.
- Fast path, phase 1 ([docs/FAST_PATH.md](docs/FAST_PATH.md)): contacts who both allow it can open a direct QUIC connection on their network. It is negotiated end-to-end encrypted over Tor, and each side's one-time certificate is pinned by the other. Messages and files then go over it first and fall back to Tor on their own.
  Off by default: a master switch and per-option switches, with per-contact settings only within them (`/fast` in the TUI and CLI). Only the `lan` path so far. Database schema v10.
- Relay: `sealtor-relay init` sets up a relay in one step — onion key, config file `relay.toml`, and (as root with systemd) a hardened `sealtor-relay.service` (key as a credential, state in tmpfs, throw-away user, no swap, no core dumps). `sealtor-relay run` reads the config file (the command line still wins); `sealtor-relay status` shows the address, mailboxes, memory use, connections and refusals. Running without a subcommand works as before.
- Relay: `sealtor-relay monitor`, a live dashboard (gauges, activity per minute, refusals), and `sealtor-relay reload` (also SIGHUP / `systemctl reload`) to apply changed limits without a restart. Both, and `status`, use a local admin socket `admin.sock` in the state directory (Unix only, owner-only, aggregate numbers only).
- Relay: a warning when the state directory is not on a RAM-backed filesystem; logs without colour codes when not on a terminal (journald).
- Personas, the first phase of group chats ([docs/GROUPS.md](docs/GROUPS.md) §3): separate accounts on the same device, with their own keys, contacts, messages and relay mailboxes, which nobody can link to your main account by any identifier. `/persona new <label>`, `/persona use <label|main>` and `/persona delete <label>` in the TUI; the daemon and the TUI open them all, and messages for an account not shown are counted in the header.
  A persona uses relay mailboxes only (on your main account's relays), never the fast path, deposits over Tor circuits of its own, fetches every 1–3 minutes on its own random schedule, waits a random 0–30 s before each copy it sends, shows others only whole minutes and calls its device `device`. Its database key is kept in the main account's database (schema v12).
  Personas follow your devices: one made (or deleted) on one device is added to (or deleted from) the others, which join its account through the ordinary link flow, without any code to type. A newly linked device gets the existing ones.

### Fixed

- Every restart logged several `ERROR … bug: missing previous key` lines from Arti: its saved onion-service state referred to keys that only lived in the previous run's memory. That state is now cleared at start (clients and relays).
- A few mailboxes could fill a relay's whole memory (each could hold up to 1000 × 64 KiB), after which every deposit to every mailbox was refused. Each mailbox now keeps a reserved floor (32 KiB by default; half the memory is set aside for floors) and may hold at most 32 MiB; only the rest is shared. Someone opening many mailboxes can still use up the shared space and the free mailbox slots, but small messages to mailboxes registered before still get through.
- A message for a device with mailboxes on several relays was deposited as the same envelope on each, so relays comparing what they hold could tell those mailboxes belong to one device. Every deposit, retry and direct attempt now gets its own sealed-sender envelope (a fresh ephemeral key around the same Olm message; the ratchet still advances once). Receivers need no change. Database schema v11.
- All connections to one relay shared a Tor circuit, so the relay could tell that the owner of a mailbox was also the one depositing into other mailboxes there, which reveals who talks to whom despite sealed sender. Each of our mailboxes is now fetched over its own circuit and each target mailbox gets its own circuit for deposits (Arti stream isolation).

- Linking a device could lose contacts: when the `Link` to the new device had to be retried (for example, its relay mailbox was not registered yet), messages queued after it could arrive first, and the new device, not yet part of the account, refused them for good. It then never learned those contacts, and they never learned it. Messages to one device are now always sent in order: none overtakes an earlier one waiting for a retry, and a relay refusing one stops the deposits after it. This made the private-Tor end-to-end test fail now and then.

- Group chats, phase 2 of [docs/GROUPS.md](docs/GROUPS.md): text groups of up to 50 members, each group in its own persona. Group invites for several people (automatic or approved by an admin), a signed roster in joining order, members who become contacts of each other automatically, and messages sent to every member separately. Admins mute (up to 24 hours) and suspend members who joined after them (at most 5 a day; removed for good after a week); members leave with a signed leave; rosters missed are fetched from whoever writes next; key fingerprints next to member names. `/group` in the TUI; group requests in the daemon protocol. Database schema v13.

- Private relays: with `access = "code"` in `relay.toml`, a relay opens mailboxes only for people with its access code (`sealtor-relay code`, `--rotate` for a new one); deposits stay open to anyone. The code is 128 random bits, a wrong one closes the connection and is counted in `status`. Clients add such a relay with `/relay add <addr> <code>`, stop using it when it refuses their code, and take a new one with `/relay code <addr> <code>`; group invites carry the codes of the private relays they suggest, and personas reuse the main account's code for a shared relay.
- `/group fork <my name> <new group>` starts a new group with the same members (or `--only a,b`): its invite goes privately to them through the old group, no admin involved; each joins with a new persona. The way out of an abusive admin or a stuck group.
- Groups tell you when messages are missing: every device numbers its group messages, and numbers that stay missing for an hour are reported as "N messages from X are missing".
- Files in groups: `/file` in a group's conversation sends to every member, up to the group's limit (`file_max_mib`, 2 MiB by default, changed by a vote); `/files` and `/save` work there too.
- `/block <name>` and `/unblock <name>` (TUI; contacts and group members alike): messages and files from a blocked account are acknowledged but dropped on this device, so the sender cannot tell; group rosters and votes still count.
- Group votes ([docs/GROUPS.md](docs/GROUPS.md) §6): members propose to promote, demote, remove or reinstate a member, rename the group or change its settings (`/group propose`, `/group vote <id> yes|veto`, `/group proposals`). Two-thirds of the members who joined at least 72 hours before pass a proposal after 7 days (plus a day for late votes); not voting counts as no. A member who joined before the proposer can veto, which raises the bar to five-sixths; nobody vetoes a proposal about themselves. A third supporting the demotion or removal of an admin freezes that admin at once and undoes its suspensions. Suspended members keep their vote and can appeal. Every client counts on its own; whoever counts first publishes the result.
- Group transport ([docs/GROUPS.md](docs/GROUPS.md) §8): each group is made with `relay` (default), `mixed` (directly onion to onion between members who are online, relays otherwise) or `tor` (no relay at all; only members online at the same time can talk). Personas run onion services only in such groups, and members of mixed groups can keep theirs off (`/group direct off`). Invites show the transport (joining one with direct connections asks for confirmation) and suggest relays; each group persona can have relays of its own (`--relay`), and the TUI warns when they are the main account's. A persona whose group is on screen fetches every 10–15 s.
- Devices that could not be reached directly get their messages through their relays for five minutes, instead of every message waiting for a direct attempt to time out.

### Changed

- Daemon protocol version 2: a request can name a persona (`"persona"`), events carry the persona they belong to (`{"event":{"persona":…,"event":…}}`), and there are `personas`, `create_persona` and `delete_persona` requests. Front ends must be updated together with the daemon.
- A data directory is used by one process at a time (`sealtor.lock`): a second `sealtor run`, `sealtor-tui` or daemon on it stops with "in use" instead of sharing the database.
- Relay: new options `--max-mailbox-mib` (default 32) and `--mailbox-floor-kib` (default 32). The number of mailboxes now follows from the memory budget: half of `--max-total-mib` divided by the floor (4096 with the defaults, previously 100,000).

## [0.2.0] - 2026-12-01

### Added

- File transfer, up to 16 MiB per file: sent as 48 KiB chunks in ordinary end-to-end encrypted messages (direct or through relays, retried like text), checked against the file's SHA-256, and kept in the encrypted database until saved.
  TUI: `/file <path>` (or drop a file onto the window), `/files`, `/save <n> [dest]`; CLI: `/file`, `/files`, `/save`. Copies reach your other devices. Database schema v9.

### Fixed

- A relay could reply to a mailbox fetch with more than one frame can hold (several 64 KiB envelopes), which made that mailbox unreadable. Replies are now limited to 192 KiB of items (at least one).

### Changed

- Releases contain only the desktop binaries (Linux, Windows, macOS). The Android / iOS libraries are still built in CI as a compile check, but are no longer published: they have no bindings yet, and the mobile apps will ship through the app stores.

## [0.1.0] - 2026-12-01

First public release. Not yet audited — do not use for sensitive communication.

### Added

- Tor onion services through Arti: every device has a stable `.onion` address; memory-only relay mailboxes for offline devices.
- One-time invites, Olm (vodozemac) end-to-end encryption between all device pairs, safety numbers.
- Multi-device accounts: link codes, a signed and versioned device list, revocation, message fan-out, sync of sent messages and contacts.
- Sealed-sender envelopes padded to 1 / 4 / 16 / 64 KiB; mailbox registration with leases, mailbox rotation, rate limits on relays and clients.
- Address and mailbox rotation on contact removal, device revocation and `/rotate`.
- 24-word recovery phrase; promotion of a linked device to primary.
- SQLCipher storage with Argon2id, passphrase change, optional OS key store (Keychain, Credential Manager, Secret Service).
- Weekly fallback-key rotation.
- `sealtor` command-line client, `sealtor-tui` terminal UI, `sealtor-relay`.
- Builds for Linux, Windows, macOS, Android and iOS; reproducible Linux builds; cargo-fuzz targets and property tests;
  end-to-end tests on a private Tor network (chutney); per-rule refusal tests; cargo-deny.
- Documentation in English and 繁體中文: protocol, threat model, audit preparation.

[Unreleased]: https://github.com/Restatw/SealTor/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Restatw/SealTor/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Restatw/SealTor/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Restatw/SealTor/releases/tag/v0.1.0
