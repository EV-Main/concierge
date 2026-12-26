-- Notification settings per product, and an operator's send
-- (docs/SCOPES-AND-APPROVALS.md §6.1, §6.2). EXPAND only: three new tables. No existing row
-- or column changes, and the previous binary reads none of them.
--
--   notification_channel_switches  — one person's switch for one channel of one scope. No row
--                              means "never touched": on for `in_app` and `email`, the
--                              catalog's default for a declared channel. A table of its own and
--                              not columns on `notification_subscribers`: the set of channels
--                              is open, and so is the set of scopes.
--   notification_sends             — one send by an operator: who, what, to which audience, and
--                              what came of it. Also its idempotency record and the ledger the
--                              rate limit and the mail quota are counted from, so both hold
--                              across restarts and replicas.
--   notification_send_recipients   — to whom, one row per person.
--
-- While both binaries run, the previous one mails a member who switched a product's email
-- off through the new one. The switch counts for every emit the new binary makes.
--
-- REVERSIBILITY: `0055_product_notifications.down.sql`. Lossy for the product switches. The
-- record of who sent what to whom is an audit trail, so the two send tables stay behind, and
-- `IF NOT EXISTS` lets this file run again over them.
SET LOCAL lock_timeout = '3s';

CREATE TABLE notification_channel_switches (
    subscriber_id UUID NOT NULL REFERENCES notification_subscribers (id),
    scope         TEXT NOT NULL REFERENCES tenants (id),
    channel       TEXT NOT NULL,
    enabled       BOOLEAN NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (subscriber_id, scope, channel),
    CONSTRAINT notification_channel_switches_channel CHECK (channel ~ '^[a-z][a-z0-9_]{0,31}$')
);

CREATE TABLE IF NOT EXISTS notification_sends (
    id              UUID PRIMARY KEY,
    sender_user_id  UUID NOT NULL REFERENCES users (id),
    idempotency_key TEXT NOT NULL,
    -- SHA-256 of the whole message with its audience: tells a retry from a reused key.
    digest          BYTEA NOT NULL,
    -- The scope whose active members it went to; NULL when users were named one by one.
    audience_scope  TEXT REFERENCES tenants (id),
    topic           TEXT NOT NULL,
    title           TEXT NOT NULL,
    body            TEXT NOT NULL,
    link            TEXT NOT NULL,
    recipients      INTEGER NOT NULL,
    in_app          INTEGER NOT NULL,
    email           INTEGER NOT NULL,
    delivered       INTEGER NOT NULL,
    suppressed      INTEGER NOT NULL,
    ineligible      INTEGER NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    client_ip       TEXT NOT NULL,
    user_agent      TEXT NOT NULL,
    CONSTRAINT notification_sends_key UNIQUE (sender_user_id, idempotency_key),
    CONSTRAINT notification_sends_key_shape CHECK (idempotency_key ~ '^[A-Za-z0-9_-]{1,64}$'),
    CONSTRAINT notification_sends_digest_len CHECK (octet_length(digest) = 32),
    CONSTRAINT notification_sends_counts CHECK (recipients = delivered + suppressed + ineligible AND in_app <= delivered AND email <= delivered)
);

-- The rate limit counts one operator's last hour, the mail quota everyone's last day.
CREATE INDEX IF NOT EXISTS notification_sends_sender_idx ON notification_sends (sender_user_id, created_at);
CREATE INDEX IF NOT EXISTS notification_sends_created_idx ON notification_sends (created_at);

CREATE TABLE IF NOT EXISTS notification_send_recipients (
    send_id UUID NOT NULL REFERENCES notification_sends (id),
    user_id UUID NOT NULL REFERENCES users (id),
    outcome TEXT NOT NULL,
    in_app  BOOLEAN NOT NULL,
    email   BOOLEAN NOT NULL,
    PRIMARY KEY (send_id, user_id),
    CONSTRAINT notification_send_recipients_outcome CHECK (outcome IN ('delivered', 'suppressed', 'ineligible'))
);

-- "What did staff send this person."
CREATE INDEX IF NOT EXISTS notification_send_recipients_user_idx ON notification_send_recipients (user_id);
