# Groups (design)

**English** | [繁體中文](zh-TW/GROUPS.md)

> Group chats built only from what one-to-one chats already do. Every group
> gets its own disposable account (a **persona**) on each member's devices. The
> members' personas become contacts of each other, and a group message is sent
> to each of them separately. Relays see ordinary one-to-one traffic and need
> no changes.
>
> **Status:** implemented (phases 1–3, §10); the wire format is in
> PROTOCOL.md §8. An earlier draft stored groups on relay "boards". It was
> dropped because it needed a new relay role, its own key schedule and many
> recovery rules, and groups could not work without it. A later draft had
> votes; they were dropped too (§6).

## 1. Goals and non-goals

- **Goal:** no relay changes and no new server role. Groups reuse invites, Olm sessions, sealed sender, mailboxes, the outbox, retries and de-duplication. Each member chooses its own relays, and a group can also run without any relay, between members who are online at the same time (§8).
- **Goal:** members do not learn each other's real accounts. Each group has its own persona (§3), which is never linked to the main account or to other personas.
- **Goal:** to a relay, a group is persona accounts exchanging one-to-one messages. No group ID, roster or member list ever reaches a relay.
- **Goal:** an admin cannot take a group over from the members who were there before it. Admins act only on members who joined after them (§5.1).
- **Goal:** removing a member takes effect at once, with no rekeying. Forward secrecy and recovery after a compromise come from Olm, per pair of devices.
- **Goal:** a group survives the loss of every admin: after 30 days without a change, the most senior member may make itself an admin (§5.1). Against an abusive admin, the way out is a new group with the same members (§7.3).
- **Not a goal:** voting. It made groups much harder to build and to audit for a case most groups never meet (§6).
- **Not a goal:** large groups. Every message is sent once per member device, so a group has at most **50 members** (§4).
- **Not a goal:** admins who can manage a group without reading it. Every member, admins included, reads everything sent while they are a member.
- **Not a goal:** a transcript that a malicious member cannot split. A member can send a message to only some of the others (§9).

## 2. Overview

```
 Alice's devices
 ├─ main account ─────────── contacts, one-to-one chats (unchanged)
 ├─ persona "book club" ──── contacts = the other members' "book club" personas
 └─ persona "work" ───────── contacts = the other members' "work" personas

 Alice's "book club" persona ──(Olm, sealed sender, own envelope)──► Bob's persona
                             ├───────────────────────────────────► Carol's persona
                             └───────────────────────────────────► … every device of every member
```

- A group is a persona plus a signed, versioned **roster** (§5): members in the order they joined, names, roles and policy.
- A group message is a `GroupText` sent to every device of every other member, each copy its own Olm message in its own envelope (as one-to-one messages already are).
- Joining is a group invite. The newcomer redeems it with an admin, the admin announces the newcomer in a new roster, and the newcomer then opens a session with every member. This is "making contacts automatically" (§7.1).
- Admins manage membership, but only over members who joined after them (§5.1). The settings are fixed when the group is made.

## 3. Personas

A persona is a complete account: its own account key, devices, Olm keys, mailboxes and database. It is a **separate profile directory**. The daemon runs several profiles at once, the TUI switches between them, and profiles share nothing except the Tor client. Almost no existing code has to change, and the separation is as strong as between two installations.

- A persona is created when the user creates or joins a group and deleted (on every device) when they leave. Rejoining creates a new, unrelated persona.
- Its keys are random, never derived from the main account, never signed by it and never sent to the main account's contacts.
- **Other devices of the user:** the persona's first device asks the user's other devices over the main account's own-devices channel (`PersonaAdd { group name }`). Each of them creates an empty profile and answers with a link code, which the persona's device accepts as if the user had typed it (the existing link flow). Deleting a persona is announced the same way (`PersonaRemoved`).

Keys alone do not keep personas apart: personas that share circuits, fetch at the same moment or carry the same clock can still be linked by a relay. So the network side has rules too:

| Leak | Rule |
|---|---|
| Shared Tor circuits | All traffic of a persona uses its own circuit lanes: one per mailbox for fetching (as for every account, so an old and a new mailbox are not linked after a rotation) and one per relay for deposits (`Lane("persona-deposit", account, relay)`). They are never shared with the main account, other personas or direct connections. Deposits of one persona share a circuit per relay instead of one circuit per mailbox, so a message to 49 members does not open 49 circuits. A relay can link those deposits to each other, but they come from one pseudonym anyway, and the separate fetch lanes keep them apart from the persona's own mailbox. |
| Fetching at the same moment | Each persona fetches on its own schedule: every 10–15 seconds at random (about as often as the main account), starting at a random offset. Never batched with the main account or other personas. What keeps personas apart is that their schedules are independent, not that they fetch seldom. |
| Sending at the same moment | The copies of a group message are sent at once, without random delays: a persona's deposits to one relay share a circuit anyway (below), so the relay already knows they come from one sender, and delays would only slow every message down. The cost is accepted in §9: a relay sees the copies reach several mailboxes together. |
| Clock and device details | Persona messages carry time in whole minutes, with a counter for order. Persona devices are named `device` and send no platform or app version. |
| Relays | A persona chooses its own relays when its group is created or joined (§8.2). Using the main account's relays is allowed but warned about: a rarely used relay that both share is a hint. |
| Onion service | A persona has an onion address only in a group whose transport allows direct connections (§8.1), and only while the member keeps it on. Anyone who knows an onion address can see when it is online, and the services of one device go up and down together: members can see when your device is online, and members of two groups where you keep it on could compare. |
| Fast path | Never used by personas: every fast path (LAN, UPnP, direct IP, and the planned relayed path) shows the IP address to the peer or to a relay. Direct connections in groups are onion to onion only. |
| Mistakes in the UI | Groups are listed with your other conversations as `#<persona label>`, whatever account is shown; opening one makes its persona speak, without ever making it a contact of the main account (nothing crosses the network between the two: they are profiles on the same device). The composer always shows which persona and name you write as, in its own colour, and moving between a group and any other conversation says who speaks now. Forwarding between a group and any other conversation asks first and never carries the original's metadata. |

**What this does not hide:** a device compromise reveals every persona on it. A writing style can be recognised. When only one persona is active at a given hour, that timing is a hint. The Tor guard is shared, but a guard sees only that you use Tor, not where your traffic goes.

## 4. Messages

New `Content` variants, accepted only by and from persona accounts:

```
GroupText     { group_id, roster: RosterRef, text }
GroupFile     { group_id, roster: RosterRef, file: FileOffer }   chunks are ordinary FileChunk messages
Roster        (Roster)                                            a new roster version, signed (§5)
RosterRequest { group_id, from_version }                          "send me the versions after this one"
JoinRequest   { group_id, name }                                  with the invite token (§7.1)
Welcome       { roster, part, parts, cards: [Card] }              the newcomer's first roster and the members' devices
Hello         { group_id }                                        a newcomer's first message to a member
Offer         { group_id, name, code }                            an invite to a new group (§7.3)
Leave         { group_id }
RosterRef     { version, hash: first 8 bytes of the roster's SHA-256 }
Card          { account, devices: [DeviceInfo] }                  DeviceInfo as in PROTOCOL §2.3
```

- Group content is accepted only from accounts in the current roster of that group. Members are ordinary contacts of the persona, so they can also write to each other privately. A group persona's contacts are its members only: whoever is not in the roster (and not waiting for approval) is removed when a roster is applied.
- Each copy uses the ordinary `Payload.message_id`, so retries and de-duplication work as they do today. The group conversation shows a message once and de-duplicates by (sender account, message ID).
- `RosterRef` in every group message lets members notice a roster they missed: a receiver that is behind sends `RosterRequest` to the sender, so it catches up as soon as anyone talks. The same version with a different hash means the group has **split** (§9): the client shows a warning and which members are on which roster.
- **Cost:** one message means one copy per device of every other member. For 50 members that is 49 or more copies. Text is small, but files are not, so `GroupFile` is limited by the policy (`file_max_mib`, default 2, at most 16) and is never downloaded automatically.

## 5. Roster

```
Member  { account: Ed25519 (persona account key), name: String (1–32 chars, unique), role: Admin | Member, since: minutes,
          muted_until: Option<minutes> }
Policy  { file_max_mib: u8 (default 2), transport: Relay | Mixed | Tor (§8.1, default Relay) }   fixed at creation
Roster  { group_id, version, at: minutes, name, members: [Member] (1–50, in joining order), policy, departures: [Leave],
          signer, signature }
signed  = "sealtor-roster-v2" ‖ group_id ‖ BE64(version) ‖ postcard(roster without signer and signature)
```

**Seniority:** a member's *rank* is their position in `members`. New members are always appended, and removing someone only closes the gap, so rank 1 is the earliest member still in the group (normally the creator). Nobody can reorder the list. Rejoining means a new persona, which goes to the end.

### 5.1 Who may change what

| Change | Who |
|---|---|
| Add a member (after approving their invite, §7.1) | an admin |
| Mute for up to 24 hours (renewable): they still read, but cannot post | an admin, over members ranked after it |
| Remove | an admin, over members ranked after it |
| Make an admin, or take the role away | an admin, over members ranked after it |
| Group name | an admin |
| Policy | nobody: fixed when the group is made |
| Leave | every member, with a signed `Leave` (§7.2) |
| Make itself an admin (**succession**) | the k-th member who is not an admin (k = 1, 2, …), once the roster has not changed for k × 30 days; nothing else in the same version |

"Ranked after" includes admins: an admin can demote or remove a later admin, never an earlier one. The creator, at rank 1, can be acted on by nobody.

**Succession** keeps a group alive when every admin is gone (lost devices, deleted personas). It needs no vote and no extra message: the successor just signs the next roster. It is safe even if an admin is in fact still there: the successor ranks after every existing admin, so it can do nothing to them, and any admin change resets the 30 days. The next member in line waits twice as long, in case the first one is gone too.

### 5.2 Accepting a roster

A client holding roster `vₙ` accepts `vₙ₊₁` only if:
1. `group_id` matches and `version = n + 1`;
2. `at` is not earlier than `vₙ.at` and not more than one hour ahead of the local clock;
3. it is signed by an admin of `vₙ` and every difference is within that admin's rights (§5.1), or by a successor whose time has come and who only made itself an admin;
4. the member order is kept (existing members in the same order, new members only at the end), the names are unique, no account appears twice, at least one member is left and the limits hold; members dropped without being removable by the signer must have a valid `Leave` in `departures`.

- **Gaps:** a roster with `version > n + 1` is held, and `RosterRequest` fetches the missing ones from whoever sent it.
- **Conflicts:** if two valid rosters claim the same `n + 1`, the lower SHA-256 wins. The losing admin is told and redoes its change on top.
- **Distribution:** whoever makes a new roster sends it to every member, including any member it removes.
- **Look-alike names:** `alice` and `aIice` are different strings, so next to each name the client shows a short fingerprint of the persona key (four emoji).

## 6. Why there are no votes

An earlier version of this design let members vote: two-thirds to change admins or settings, a veto by earlier members that raised the bar to five-sixths, a third to freeze an admin, suspensions with 7 days to appeal. It was built and then removed before any release, because:

- **Most groups never need it.** It protects against an abusive admin and against losing every admin. Succession (§5.1) covers the second; a new group with the same members (§7.3) covers the first, the way people leave a group in any messenger.
- **It was the most complex and least auditable part.** Certificates, vetoes that must reach everyone, freezes that undo suspensions, conflicting results and inactive voters each needed rules of their own, and each rule was a way for one malicious member to split or stall a group.
- **Admins are kept in check by rank instead:** they act only on members who joined after them, so an admin added later can never remove or demote the members who were there first.

## 7. Membership

### 7.1 Invites and joining

```
GroupInvite { group_id, name, invite: Invite (of the admin's persona), max_uses: 1–50, expires_at (≤ 7 days), approval: Auto | Manual,
              transport (§8.1), relays: [onion address] (suggestions, §8.2), signature }
code        = "sealtor-group2:" + base64url(postcard(GroupInvite))
```

1. The newcomer's client creates a new persona and redeems the invite with the admin's persona. This is the existing contact invite, except that one token can be redeemed by up to `max_uses` accounts. The first message carries a `JoinRequest` with the name the newcomer wants.
2. The admin's client approves (`Auto`) or asks the admin (`Manual`). It then publishes a roster that adds the newcomer at the end and sends it to every member.
3. The admin sends the newcomer a `Welcome`: the current roster (trusted like an invite, being the first one it accepts) and a `Card` for every member, split into several messages so each fits an envelope.
4. The newcomer sends a `Hello`, with an intro, to every device of every member, and every member, having received the newcomer's devices from the admin (`GroupCards`), does the same towards the newcomer. This needs **one new authorization case** (PROTOCOL §4.3): a persona accepts an unknown account if that account is in the current roster of its group. Because both sides say hello, whichever message arrives after the receiver has the roster opens the session; nothing has to be held back.
5. Members answer with their routes as usual (§4.4 step 5), which confirms the session.

A new member sees only what is sent after they join, because nothing is stored centrally. The main account never accepts unknown accounts this way. Only persona accounts do, and only for accounts in a roster.

### 7.2 Removing and leaving

- **Removing** takes effect at once: a roster without the member is sent to everyone, including the removed member, whose group then ends as if it had left. Every client deletes that contact (once nothing more waits to be sent to it), its sessions and pending copies for it, and refuses anything more from it. There is no key to rotate, because nothing is shared. A removed member can be invited again, with a new persona.
- **Muting** (`muted_until`) is lighter: the member still reads, but cannot post until it ends. For spam and arguments, muting is enough.
- Routes are **not** rotated by default: rotating would cost every member a message to every other member. The removed member can still deposit into members' mailboxes, but everything it sends is refused, within the relay's per-mailbox limits. A member who gets junk rotates its routes (`/rotate`).
- **Leaving:** a signed `Leave` to everyone. Clients drop the member at once, the next admin roster records it, and the persona can then be deleted on all of the user's devices.
- A copy from a removed member that arrives before the receiver has the new roster is still shown. This is a race of a few minutes at most.

### 7.3 Starting a new group with the same members

Every member is already a contact of every other member. So any member can start a new group and invite the members it chooses (`/group fork`): it makes the new group with a new persona, and sends the new group's invite through the old group, privately, to those members (`GroupOffer`), with no admin involved. Each of them joins with a new persona of its own, like any newcomer (a persona has one group), and the new roster starts its own order, with the starter at rank 1. This is the way out of an abusive admin, and it is cheap.

### 7.4 What admins can and cannot do

- **Can:** approve joins and add members; mute, remove, promote and demote members (admins too) **ranked after them**; rename the group.
- **Cannot:** act on earlier-ranked members, change the policy, post as another member, read more than any member, or learn anyone's real account.
- A group with one admin relies on succession if that admin is lost (§5.1); a second admin avoids the 30-day wait.

## 8. Transport, relays and delivery

### 8.1 Transport (a group setting)

| Transport | How copies travel | Needs a relay | Members see when you are online | Messages while you are offline |
|---|---|---|---|---|
| **Relay** (default) | always through relays | yes | no | wait in your mailbox |
| **Mixed** | directly, onion to onion, when both are online; through relays otherwise | yes | yes, if you keep your onion on | wait in your mailbox |
| **Tor** | only directly | no | yes | not delivered: both must be online at the same time |

- The creator chooses it, seeing all three and what they cost; without a choice it is **Relay**. It is part of the signed roster policy, so every member sees it, and it cannot be changed afterwards.
- The invite shows it, so a newcomer knows before joining what it would reveal.
- A member may be more private than its group: in a **Mixed** group it can keep its onion off, and the others then send to it through relays. In a **Tor** group every member needs its onion on.
- **Sending:** directly to devices with an onion address, otherwise through their relays, otherwise the copy waits in the outbox (retried for 7 days). A device that could not be reached directly is sent to through relays for the next 5 minutes, so one member being offline does not slow every message down.
- **Receiving:** relays are fetched on the persona's schedule (§3), every 10–15 seconds.

### 8.2 Relays (each member's own)

- A member chooses one or more relays when it creates or joins the group; the client warns if they are the main account's. The invite may suggest relays; the newcomer picks from them or names others.
- Each copy is deposited into **every** mailbox of the recipient's device (default), so any one of its relays is enough. As an advanced option a member can ask to receive each copy on **one relay at random**: each relay then sees only part of its mail, at the cost of retries when that relay is down.
- Members spread over several relays keep any single relay from seeing the whole group's bursts (§9); when everybody uses the same relay, that relay sees the group's size and rhythm.
- Without any relay (**Tor** transport), a copy reaches a member only while both are online.

### 8.3 Delivery and ordering

- Every copy goes through the persona's outbox: its own envelope, retries for 7 days and the relay mailbox lifetime, as for one-to-one messages. A member who was offline gets the copies from their mailbox when they come back.
- Messages are shown in HLC order, ties broken by message ID.
- There is no global sequence, so a member can miss a message if the sender's copy to them failed for 7 days, as with one-to-one messages. Nothing tells the member; nothing could get it back.

## 9. Threat model (to merge into THREAT_MODEL.md as section L)

| Who | Learns | Cannot |
|---|---|---|
| A relay | that some persona mailboxes get one-to-one messages; from bursts at the same time, which mailboxes probably belong to one group and roughly how big it is (accepted: hiding it took delays of up to half a minute on every message) | tell that it is a group by any identifier, read anything, or link a persona to an account or to other personas by identifiers |
| Several colluding relays | the same, plus timing across relays | link by identifiers or bytes |
| A member | every member's persona, name, role and rank, all messages since they joined, who sent what | learn real accounts, link a persona to other groups, or read what was sent before they joined or after they left |
| An admin | the same as a member, plus join requests | act on earlier-ranked members, change the policy, post as someone else |
| A successor | the same as a member | become an admin before the roster has been quiet for 30 days, or act on the admins already there |
| A removed member | everything up to their removal | receive anything sent after the others have the new roster |
| A malicious member | — | post as someone else. It **can** send different messages to only some members, or spam, within relay limits and local mute and block |
| Someone with a leaked invite | the group name and the admin persona's mailboxes; can ask to join | join without approval (`Manual`), or more than `max_uses` times |

### 9.1 Which risks are new

| Risk | Status |
|---|---|
| Accepting contacts the user did not add | **New.** Only persona accounts do it, only for accounts in a roster signed by an admin, and only as group contacts. The main account never does. The main audit focus. |
| Admins can read everything, add and remove members | **New, inherent.** Only over later members; the others can leave for a new group (§7.3). |
| A relay guesses group membership from bursts | **New in scale.** One-to-one traffic has the same timing leak, but a group sends more at once. Accepted (§3); members spread over relays blur it (§8.2). |
| A successor takes over a quiet group whose admin is still there | **New.** It ranks after that admin and can do nothing to it; the admin can demote it at once. |
| Personas on one device linked by circuits, timing, clock or onion uptime | **New.** The rules in §3. |
| A member sends different messages to different members | **New**, documented, not prevented. |
| A member splits the group (different rosters or messages to different members) | **New.** Detected by roster hash (§4), not prevented. |
| Traffic and relay storage grow with group size | **New.** At most 50 members, a file limit per group. |
| Identical envelopes and shared circuits | **Existed for one-to-one and fixed there** (a fresh envelope per copy, circuit lanes). Groups use the same code. |
| A relay restart loses unread copies | **Existing**, unchanged. It affects the members whose mailbox is on that relay. |

### 9.2 What a member still risks (and what is planned)

| # | Risk | Who can do it | Now |
|---|---|---|---|
| 1 | The persona's relays are the main account's: a rarely used relay shared by both is a hint | a member who is also your contact | to fix: own relays per persona (§8.2) |
| 2 | The persona has as many devices as the main account (its device list is in every card) | a member who is also your contact | accepted for now; a weak hint |
| 3 | When you write, compared with when your main account is active | a member watching for a long time | coarse time (§3); habits remain |
| 4 | Writing style and content | people who know you | cannot be prevented |
| 5 | A compromised device reveals every persona on it | the attacker | cannot be prevented |
| 6 | Filling your mailbox: members know its id, removed members too | any member or former member | relay limits per mailbox; `/rotate` by hand |
| 7 | Private messages from members | any member | `/block`: their messages and files are dropped on this device, unseen by them; rosters still count |
| 8 | Different messages to different members | a malicious member | detected for rosters, not prevented |
| 9 | Admin abuse (mute, remove, read everything) | an admin | only over later members; a new group with the others (§7.3) |
| 10 | The group's size and rhythm from bursts | a relay many members share | members spread over relays (§8.2); accepted otherwise |
| 11 | Timing between a persona and the main account on one relay | that relay | separate circuits and schedules; own relays per persona (§8.2) |
| 12 | Uptime seen by members (and compared across groups) | members of **Mixed** and **Tor** groups | only if the member keeps its onion on (§8.1) |
| 13 | No relay: a single relay down stops a **Relay** group; offline members miss **Tor** groups' messages | — | several relays; transport chosen per group |

**Known limits:**
- A member keeps everything they received before they were removed. Nothing can take that back.
- A malicious member can split the conversation by sending messages to only some members. Clients detect a split roster and show it, but cannot undo it.
- An admin who joined early can remove anyone after it. Members cannot outvote it; they can only start a new group without it (§7.3).

## 10. Phases

| Phase | Scope |
|---|---|
| 1 | Personas: several profiles in one daemon, persona lanes, own fetch schedules, coarse clock and neutral device names, adding personas to the user's other devices, deletion. **Done.** |
| 2 | Groups with text: invites (`Auto`/`Manual`, `max_uses`), roster with admins and ranks, `Welcome` and automatic sessions, sending to everyone, muting, removing, promoting, demoting and leaving, succession, catching up on missed rosters, split detection, name fingerprints. Up to 50 members. In the TUI, groups are conversations next to contacts (`/chat #label`). **Done**, with these limits: only the device a persona was created or joined on signs (invites, admin actions, leaving); when two admins change the roster at once, the losing admin is told and redoes the change by hand; after leaving, the persona stays (read-only) until deleted. |
| 2b | Transport per group (`Relay`, `Mixed`, `Tor`) shown in invites, personas' own onion services in Mixed and Tor groups, remembering unreachable devices, relays chosen per persona when creating or joining, suggested relays in invites, one-relay-at-random deposits. **Done except the one-relay-at-random deposits.** |
| 3 | Files in groups, local block, a new group with the same members. **Done.** (Votes, appeals and gap detection were built here and then removed, §6.) |
| Later | Named personas shared by several groups; private messages between members; larger groups (Sender Keys or MLS). |
