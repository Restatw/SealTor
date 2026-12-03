//! Forward-only migrations tracked with `PRAGMA user_version`.
//! Never edit a released migration; append a new one.

pub const MIGRATIONS: &[&str] = &[
    // v1 — M1 baseline. Every message/outbox row is keyed by device for multi-device.
    r#"
    CREATE TABLE local_account (
        id              INTEGER PRIMARY KEY CHECK (id = 1),
        account_id      BLOB NOT NULL,
        account_secret  BLOB NOT NULL,   -- TODO(M5): move to KeyStore / backup phrase
        created_at_ms   INTEGER NOT NULL
    );

    CREATE TABLE local_device (
        id              INTEGER PRIMARY KEY CHECK (id = 1),
        device_id       BLOB NOT NULL,
        device_secret   BLOB NOT NULL,
        device_cert     BLOB NOT NULL,
        name            TEXT NOT NULL,
        send_counter    INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE contacts (
        account_id      BLOB PRIMARY KEY,
        name            TEXT NOT NULL UNIQUE,
        verified        INTEGER NOT NULL DEFAULT 0,
        created_at_ms   INTEGER NOT NULL
    );

    CREATE TABLE contact_devices (
        device_id       BLOB PRIMARY KEY,
        account_id      BLOB NOT NULL REFERENCES contacts(account_id) ON DELETE CASCADE,
        device_cert     BLOB NOT NULL,
        address         TEXT,            -- NULL: device has no inbound address (mobile mode)
        last_seen_ms    INTEGER
    );
    CREATE INDEX contact_devices_account ON contact_devices(account_id);

    CREATE TABLE messages (
        message_id      BLOB PRIMARY KEY,
        peer_account    BLOB NOT NULL,   -- conversation key
        sender_account  BLOB NOT NULL,
        sender_device   BLOB NOT NULL,
        counter         INTEGER NOT NULL,
        outgoing        INTEGER NOT NULL,
        body            BLOB NOT NULL,
        sent_at_ms      INTEGER NOT NULL,
        received_at_ms  INTEGER,
        state           INTEGER NOT NULL -- 0 pending, 1 delivered (>=1 device acked), 2 received
    );
    CREATE INDEX messages_peer_time ON messages(peer_account, sent_at_ms);

    CREATE TABLE outbox (
        message_id      BLOB NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
        target_device   BLOB NOT NULL,
        attempts        INTEGER NOT NULL DEFAULT 0,
        next_attempt_ms INTEGER NOT NULL,
        PRIMARY KEY (message_id, target_device)
    );

    CREATE TABLE relays (
        address         TEXT PRIMARY KEY,
        mailbox_id      BLOB,
        added_at_ms     INTEGER NOT NULL
    );
    "#,
    // v2 — M2: hybrid logical clock as the conversation sort key.
    r#"
    ALTER TABLE messages ADD COLUMN hlc INTEGER NOT NULL DEFAULT 0;
    UPDATE messages SET hlc = (sent_at_ms << 16) + (counter & 65535);
    DROP INDEX messages_peer_time;
    CREATE INDEX messages_peer_hlc ON messages(peer_account, hlc);
    "#,
    // v3 — M3: relay mailboxes (ours, with the fetch secret; contacts', id only).
    r#"
    DROP TABLE relays;

    CREATE TABLE my_mailboxes (
        relay_address   TEXT PRIMARY KEY,
        mailbox_id      BLOB NOT NULL,
        fetch_secret    BLOB NOT NULL,
        added_at_ms     INTEGER NOT NULL
    );

    CREATE TABLE contact_mailboxes (
        device_id       BLOB NOT NULL REFERENCES contact_devices(device_id) ON DELETE CASCADE,
        relay_address   TEXT NOT NULL,
        mailbox_id      BLOB NOT NULL,
        PRIMARY KEY (device_id, relay_address)
    );
    "#,
    // v4 — M3b: onion service identity seed of this device (fixed .onion address).
    r#"
    ALTER TABLE local_device ADD COLUMN service_key BLOB;
    "#,
    // v5 — M4: E2EE (Olm), versioned routes, one-time invites.
    r#"
    ALTER TABLE local_device ADD COLUMN olm_account TEXT;        -- vodozemac pickle (JSON)
    ALTER TABLE local_device ADD COLUMN olm_bundle BLOB;         -- our signed public DeviceBundle
    ALTER TABLE local_device ADD COLUMN routes_version INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE local_device ADD COLUMN last_address TEXT;       -- last address we listened on

    ALTER TABLE contact_devices ADD COLUMN olm_identity BLOB;
    ALTER TABLE contact_devices ADD COLUMN olm_fallback BLOB;
    ALTER TABLE contact_devices ADD COLUMN intro_token BLOB;     -- their invite token we present
    ALTER TABLE contact_devices ADD COLUMN routes_version INTEGER NOT NULL DEFAULT 0;

    ALTER TABLE messages ADD COLUMN kind INTEGER NOT NULL DEFAULT 0;   -- 0 text, 1 control
    ALTER TABLE outbox ADD COLUMN sealed BLOB;                   -- ciphertext, encrypted once

    CREATE TABLE olm_sessions (
        device_id       BLOB NOT NULL REFERENCES contact_devices(device_id) ON DELETE CASCADE,
        session_id      TEXT NOT NULL,
        pickle          TEXT NOT NULL,
        last_used_ms    INTEGER NOT NULL,
        PRIMARY KEY (device_id, session_id)
    );

    CREATE TABLE invite_tokens (
        token           BLOB PRIMARY KEY,
        expires_at_ms   INTEGER NOT NULL,
        used_by_device  BLOB             -- bound to the first device that redeems it
    );

    -- "verified" now means: safety number confirmed by the user.
    UPDATE contacts SET verified = 0;
    "#,
    // v6 — M5: multi-device. Our own other devices live in `contact_devices`
    // under a hidden "self" contact row, so sessions/routes/outbox work unchanged.
    r#"
    ALTER TABLE contacts ADD COLUMN is_self INTEGER NOT NULL DEFAULT 0;
    ALTER TABLE contacts ADD COLUMN device_list BLOB;            -- newest signed DeviceList
    ALTER TABLE contacts ADD COLUMN device_list_version INTEGER NOT NULL DEFAULT 0;

    ALTER TABLE contact_devices ADD COLUMN bundle BLOB;          -- signed DeviceBundle (forwarded in syncs)
    ALTER TABLE contact_devices ADD COLUMN send_intro INTEGER NOT NULL DEFAULT 1;  -- introduce us again

    ALTER TABLE local_device ADD COLUMN link_token BLOB;         -- pending "link this device" code
    ALTER TABLE local_device ADD COLUMN link_expires_ms INTEGER;

    ALTER TABLE invite_tokens ADD COLUMN used_by_account BLOB;   -- invites now bind to an account
    "#,
    // v7 — M6: mailboxes can be rotated; old ones are drained, then closed.
    r#"
    CREATE TABLE my_mailboxes_v7 (
        mailbox_id      BLOB PRIMARY KEY,
        relay_address   TEXT NOT NULL,
        fetch_secret    BLOB NOT NULL,
        added_at_ms     INTEGER NOT NULL,
        retired_at_ms   INTEGER          -- no longer advertised; closed after a grace period
    );
    INSERT INTO my_mailboxes_v7 (mailbox_id, relay_address, fetch_secret, added_at_ms)
        SELECT mailbox_id, relay_address, fetch_secret, added_at_ms FROM my_mailboxes;
    DROP TABLE my_mailboxes;
    ALTER TABLE my_mailboxes_v7 RENAME TO my_mailboxes;
    "#,
    // v8 — fallback key rotation schedule.
    r#"
    ALTER TABLE local_device ADD COLUMN fallback_rotated_ms INTEGER NOT NULL DEFAULT 0;
    "#,
    // v9 — file transfer. A file is identified by (owner account, file id);
    // its chunks may arrive before its description.
    r#"
    CREATE TABLE files (
        owner_account   BLOB NOT NULL,   -- account that sent the file
        file_id         BLOB NOT NULL,
        name            TEXT,            -- NULL until the description arrives
        size            INTEGER,
        sha256          BLOB,
        chunks          INTEGER,
        status          INTEGER NOT NULL DEFAULT 0,  -- 0 incomplete, 1 complete, 2 corrupt
        created_at_ms   INTEGER NOT NULL,
        PRIMARY KEY (owner_account, file_id)
    );

    CREATE TABLE file_chunks (
        owner_account   BLOB NOT NULL,
        file_id         BLOB NOT NULL,
        idx             INTEGER NOT NULL,
        data            BLOB NOT NULL,
        PRIMARY KEY (owner_account, file_id, idx),
        FOREIGN KEY (owner_account, file_id) REFERENCES files(owner_account, file_id) ON DELETE CASCADE
    );
    "#,
    // v10 — fast path settings (docs/FAST_PATH.md). Missing rows mean the
    // default (global) or "inherit" (per contact).
    r#"
    CREATE TABLE fast_settings (
        name            TEXT PRIMARY KEY,   -- "enabled" or an option name
        value           INTEGER NOT NULL
    );

    CREATE TABLE fast_contact (
        account_id      BLOB NOT NULL REFERENCES contacts(account_id) ON DELETE CASCADE,
        name            TEXT NOT NULL,      -- an option name
        value           INTEGER NOT NULL,   -- 1 on, 0 off
        PRIMARY KEY (account_id, name)
    );
    "#,
    // v11 — the outbox keeps the Olm-encrypted inner message instead of the
    // sealed-sender envelope, so every deposit gets a fresh envelope and two
    // relays never hold the same bytes. Rows from before keep `sealed`.
    r#"
    ALTER TABLE outbox ADD COLUMN olm_inner BLOB;
    "#,
    // v12 — personas (docs/GROUPS.md §3). A persona is a separate account in
    // its own data directory; `persona` marks such a database. The main
    // account keeps each persona's database key, so unlocking the main
    // account unlocks its personas.
    r#"
    ALTER TABLE local_account ADD COLUMN persona INTEGER NOT NULL DEFAULT 0;

    CREATE TABLE personas (
        persona_id      BLOB PRIMARY KEY,   -- 16 random bytes; its directory is the hex form
        label           TEXT NOT NULL UNIQUE,
        db_key          BLOB NOT NULL,      -- 32 bytes
        created_at_ms   INTEGER NOT NULL,
        account_id      BLOB NOT NULL,      -- the persona's account (on other devices: once linked)
        origin          INTEGER NOT NULL,   -- created on this device, which links the others
        requested_by    BLOB,               -- own device that asked us to add it (sends it our link code)
        removed         INTEGER NOT NULL DEFAULT 0  -- deleted on another device; erased when closed
    );
    "#,
    // v13 — groups (docs/GROUPS.md), kept by the persona of each group. Group
    // messages are ordinary messages whose conversation key is the group id.
    r#"
    CREATE TABLE groups (
        group_id        BLOB PRIMARY KEY,
        state           INTEGER NOT NULL,   -- 0 joining (waiting for the Welcome), 1 member, 2 left
        my_name         TEXT NOT NULL,      -- the name asked for when joining
        inviter         BLOB,               -- account we joined through (while joining)
        created_at_ms   INTEGER NOT NULL,
        transport       INTEGER NOT NULL DEFAULT 0, -- 0 relay, 1 mixed, 2 Tor (from the roster or the invite)
        direct          INTEGER NOT NULL DEFAULT 1, -- our own onion service on, where the transport allows it
        next_seq        INTEGER NOT NULL DEFAULT 1  -- this device's next group message number
    );

    -- Numbers of the group messages this device sent (the same in every copy).
    CREATE TABLE group_sent (
        message_id      BLOB PRIMARY KEY,
        seq             INTEGER NOT NULL
    );

    -- The highest number seen from each sending device, and numbers missing
    -- since when: reported once they stayed missing for a while.
    CREATE TABLE group_seen (
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        device          BLOB NOT NULL,
        last            INTEGER NOT NULL,
        PRIMARY KEY (group_id, device)
    );
    CREATE TABLE group_missing (
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        device          BLOB NOT NULL,
        seq             INTEGER NOT NULL,
        since_ms        INTEGER NOT NULL,
        PRIMARY KEY (group_id, device, seq)
    );

    CREATE TABLE group_rosters (
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        version         INTEGER NOT NULL,
        roster          BLOB NOT NULL,      -- postcard(Roster)
        PRIMARY KEY (group_id, version)
    );

    CREATE TABLE group_invites (
        token           BLOB PRIMARY KEY,
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        max_uses        INTEGER NOT NULL,
        expires_at_ms   INTEGER NOT NULL,
        manual          INTEGER NOT NULL
    );

    CREATE TABLE group_invite_uses (
        token           BLOB NOT NULL REFERENCES group_invites(token) ON DELETE CASCADE,
        account_id      BLOB NOT NULL,
        PRIMARY KEY (token, account_id)
    );

    -- Join requests: waiting for an admin (manual invites), or approved.
    CREATE TABLE group_requests (
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        account_id      BLOB NOT NULL,
        name            TEXT NOT NULL,
        manual          INTEGER NOT NULL,
        at_ms           INTEGER NOT NULL,
        PRIMARY KEY (group_id, account_id)
    );

    -- Proposals (docs/GROUPS.md §6), until counted or dropped.
    CREATE TABLE group_proposals (
        hash            BLOB PRIMARY KEY,
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        proposal        BLOB NOT NULL,      -- postcard(Proposal)
        closed          INTEGER NOT NULL DEFAULT 0, -- counted, applied or dropped
        frozen          INTEGER NOT NULL DEFAULT 0  -- its freeze was published
    );

    -- Yes votes and vetoes, as signed.
    CREATE TABLE group_ballots (
        proposal        BLOB NOT NULL REFERENCES group_proposals(hash) ON DELETE CASCADE,
        voter           BLOB NOT NULL,
        veto            INTEGER NOT NULL,
        ballot          BLOB NOT NULL,      -- postcard(Ballot)
        PRIMARY KEY (proposal, voter, veto)
    );

    -- Access codes of private relays, and whether the relay refused ours.
    CREATE TABLE relay_access (
        relay_address   TEXT PRIMARY KEY,
        code            BLOB,               -- 16 bytes; NULL: none given
        refused         INTEGER NOT NULL DEFAULT 0
    );

    -- Blocked locally: their messages and files are dropped unseen.
    CREATE TABLE blocked (
        account_id      BLOB PRIMARY KEY
    );

    -- Signed leaves, until a roster drops the member (and as its evidence).
    CREATE TABLE group_leaves (
        group_id        BLOB NOT NULL REFERENCES groups(group_id) ON DELETE CASCADE,
        account         BLOB NOT NULL,      -- 32-byte account key
        leave           BLOB NOT NULL,      -- postcard(Leave)
        PRIMARY KEY (group_id, account)
    );
    "#,
    // v14 — groups without votes, suspensions or message numbers
    // (docs/GROUPS.md §6). Rosters of 0.3.0 cannot be read any more, so its
    // groups are dropped from their personas; their messages stay.
    // `groups.next_seq` stays, unused: SQLite cannot drop a table's last
    // column when a comment follows it in the table's definition.
    r#"
    DROP TABLE group_ballots;
    DROP TABLE group_proposals;
    DROP TABLE group_missing;
    DROP TABLE group_seen;
    DROP TABLE group_sent;
    DELETE FROM group_invite_uses;
    DELETE FROM group_invites;
    DELETE FROM group_requests;
    DELETE FROM group_leaves;
    DELETE FROM group_rosters;
    DELETE FROM groups;
    "#,
    // v15 — conversation sequence numbers and recovery (PROTOCOL.md §8).
    // Per device pair: the next number we send (`seq_next`), whether the
    // device takes part (`seq_capable`), what we sent and wait to have
    // confirmed (`seq_sent`), and what we know of what it sent us
    // (`seq_peer`). Ranges are stored as text, "a-b,c-d".
    r#"
    ALTER TABLE contact_devices ADD COLUMN seq_next INTEGER NOT NULL DEFAULT 1;
    ALTER TABLE contact_devices ADD COLUMN seq_capable INTEGER NOT NULL DEFAULT 0;

    ALTER TABLE outbox ADD COLUMN seq INTEGER;
    ALTER TABLE outbox ADD COLUMN relay_only INTEGER NOT NULL DEFAULT 0;

    CREATE TABLE seq_sent (
        target_device   BLOB NOT NULL REFERENCES contact_devices(device_id) ON DELETE CASCADE,
        seq             INTEGER NOT NULL,
        message_id      BLOB NOT NULL REFERENCES messages(message_id) ON DELETE CASCADE,
        sent_at_ms      INTEGER NOT NULL,
        deposited_at_ms INTEGER NOT NULL,
        PRIMARY KEY (target_device, seq)
    );
    CREATE INDEX seq_sent_message ON seq_sent(message_id, target_device);

    CREATE TABLE seq_peer (
        device_id       BLOB PRIMARY KEY REFERENCES contact_devices(device_id) ON DELETE CASCADE,
        received        INTEGER NOT NULL DEFAULT 0,
        above           TEXT NOT NULL DEFAULT '',
        head            INTEGER NOT NULL DEFAULT 0,
        dirty           INTEGER NOT NULL DEFAULT 0,
        report_due_ms   INTEGER,
        gap_since_ms    INTEGER,
        gone            TEXT NOT NULL DEFAULT ''
    );

    CREATE TABLE seq_settings (
        name            TEXT PRIMARY KEY,
        value           INTEGER NOT NULL
    );
    "#,
];
