-- Account connections (`docs/CONNECTIONS.md`): a provider identity that also carries the
-- grant to act as the person on the provider, brokered to first-party apps. EXPAND only:
-- every new column is nullable or has a constant default, so the previous binary, which
-- names its columns, keeps inserting identities (as `linked`) and reading clients.
--
--   user_identities          — the row IS the connection: `login`, `display_name`, the
--                              grant's tokens SEALED under CONNECTION_SEAL_KEY_FILE
--                              (AES-256-GCM, bound to provider, subject, account and slot),
--                              their expiries, and `state`: `linked` signs in only (no
--                              tokens), `active` holds a live grant, `broken` holds one
--                              GitHub refused (`revoked`) or that lapsed (`expired`).
--                              Existing rows read `linked`; the next GitHub sign-in or
--                              "connect" fills the same row — GitHub's user id is the same
--                              under the OAuth app and the GitHub App.
--   user_identities_one_github — "the account's GitHub connection" names one row. A
--                              duplicate already in place fails this migration loudly
--                              (0029's stance): it has no automatic answer.
--   rp_clients.staff_connection_providers — the registry half of consent: the providers a
--                              client may be brokered tokens of, for staff accounts only.
--                              Written by migration only, as every registry change is.
--   rp_clients_redirect_uris_count — 0 is now legal: a client that signs nobody in and
--                              only calls service-credential RPCs (`tedi`, behind the
--                              staff gate).
--   connection_events        — the PullConnectionEvents stream, written by a TRIGGER so
--                              every writer of `user_identities` (resolve's link, 0029's
--                              mirror, the previous binary) is caught. An update emits only
--                              when something a consumer reads moved: a token rotation
--                              emits nothing. The append takes a transaction-scoped
--                              advisory lock first, so position order is commit order
--                              (the `user_outbox` argument).
--
-- Seeds: tenant `team` ("Team tasks", no origins) and its client `tedi` (aud `tedi`, no
-- redirect URI, GitHub brokered). No secret: the boot writes it from
-- `RP_CLIENT_SECRET_TEDI`, and until then the client authenticates nowhere.
--
-- `lock_timeout`: ALTER TABLE takes ACCESS EXCLUSIVE on `user_identities` (every sign-in
-- reads it) and `rp_clients`; migrations run ON BOOT. SET LOCAL: a session SET would
-- outlive this migration on the pooled connection.
--
-- REVERSIBILITY: `0052_connections.down.sql`. Lossy: the sealed grants (every connection
-- reads `linked` again), the stream, and `team`/`tedi` with whatever they wrote.
SET LOCAL lock_timeout = '3s';

ALTER TABLE user_identities
    ADD COLUMN login              TEXT,
    ADD COLUMN display_name       TEXT,
    ADD COLUMN state              TEXT NOT NULL DEFAULT 'linked',
    ADD COLUMN access_sealed      BYTEA,
    ADD COLUMN access_expires_at  BIGINT,
    ADD COLUMN refresh_sealed     BYTEA,
    ADD COLUMN refresh_expires_at BIGINT,
    ADD COLUMN granted_at         BIGINT,
    ADD COLUMN verified_at        BIGINT,
    ADD COLUMN broken_reason      TEXT,
    ADD CONSTRAINT user_identities_state CHECK (state IN ('linked', 'active', 'broken')),
    ADD CONSTRAINT user_identities_grant CHECK (
        (state = 'linked') = (access_sealed IS NULL)
        AND (access_sealed IS NULL) = (access_expires_at IS NULL)
        AND (access_sealed IS NULL) = (refresh_sealed IS NULL)
        AND (access_sealed IS NULL) = (refresh_expires_at IS NULL)
        AND (access_sealed IS NULL) = (granted_at IS NULL)
    ),
    ADD CONSTRAINT user_identities_broken_reason CHECK ((state = 'broken') = (broken_reason IS NOT NULL) AND broken_reason IN ('revoked', 'expired')),
    ADD CONSTRAINT user_identities_login_len CHECK (char_length(login) BETWEEN 1 AND 100),
    ADD CONSTRAINT user_identities_display_name_len CHECK (char_length(display_name) BETWEEN 1 AND 255);

CREATE UNIQUE INDEX user_identities_one_github ON user_identities (user_id, provider) WHERE provider = 'github';

ALTER TABLE rp_clients
    ADD COLUMN staff_connection_providers TEXT[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT rp_clients_staff_connection_providers CHECK (staff_connection_providers <@ ARRAY['github']::TEXT[]),
    DROP CONSTRAINT rp_clients_redirect_uris_count,
    ADD CONSTRAINT rp_clients_redirect_uris_count CHECK (cardinality(redirect_uris) BETWEEN 0 AND 16);

CREATE TABLE connection_events (
    position      BIGSERIAL PRIMARY KEY,
    event_id      UUID NOT NULL UNIQUE DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users (id),
    auth_subject  TEXT NOT NULL,
    provider      TEXT NOT NULL,
    subject       TEXT NOT NULL,
    login         TEXT,
    display_name  TEXT,
    state         TEXT NOT NULL,
    broken_reason TEXT,
    linked_at     BIGINT NOT NULL,
    verified_at   BIGINT,
    lapses_at     BIGINT,
    occurred_at   BIGINT NOT NULL,
    CONSTRAINT connection_events_state CHECK (state IN ('linked', 'active', 'broken', 'removed'))
);

CREATE FUNCTION user_identities_connection_event() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    r user_identities%ROWTYPE;
    event_state TEXT;
BEGIN
    IF TG_OP = 'UPDATE'
       AND NEW.user_id = OLD.user_id
       AND NEW.login IS NOT DISTINCT FROM OLD.login
       AND NEW.display_name IS NOT DISTINCT FROM OLD.display_name
       AND NEW.state = OLD.state
       AND NEW.broken_reason IS NOT DISTINCT FROM OLD.broken_reason THEN
        RETURN NULL;
    END IF;
    IF TG_OP = 'DELETE' THEN
        r := OLD;
        event_state := 'removed';
    ELSE
        r := NEW;
        event_state := NEW.state;
    END IF;
    -- "CONNEV"; distinct from the other streams' keys so they do not serialise each other.
    PERFORM pg_advisory_xact_lock(67797878698686);
    INSERT INTO connection_events (user_id, auth_subject, provider, subject, login, display_name, state, broken_reason, linked_at, verified_at, lapses_at, occurred_at)
    SELECT r.user_id, u.auth_subject, r.provider, r.subject, r.login, r.display_name, event_state,
           CASE WHEN event_state = 'removed' THEN NULL ELSE r.broken_reason END,
           r.linked_at, r.verified_at,
           CASE WHEN event_state = 'removed' THEN NULL ELSE r.refresh_expires_at END,
           extract(epoch FROM clock_timestamp())::BIGINT
    FROM users u WHERE u.id = r.user_id;
    RETURN NULL;
END
$$;

CREATE TRIGGER user_identities_connection_event
AFTER INSERT OR UPDATE OR DELETE ON user_identities
FOR EACH ROW EXECUTE FUNCTION user_identities_connection_event();

INSERT INTO tenants (id, namespace, granting_seats_hold_all, created_at, display_name)
VALUES ('team', 'team', FALSE, extract(epoch FROM now())::BIGINT, 'Team tasks');

INSERT INTO rp_clients (client_id, audience, redirect_uris, tenant_id, created_at, staff_connection_providers)
VALUES ('tedi', 'tedi', '{}', 'team', extract(epoch FROM now())::BIGINT, ARRAY['github']);
