-- Consent per account × client × provider (`docs/CONNECTIONS.md` §4): how a non-staff account's
-- connection reaches a first-party app. EXPAND only: the previous binary names its columns and
-- never reads these.
--
--   rp_clients.consent_connection_providers — the registry half: the providers a client may be
--                              brokered for an account that consented to it. Migration-only, as
--                              every registry write is.
--   connection_consents      — the person's half, written by the consent page and dropped by
--                              "withdraw" on the account page. Read on every broker call.
--   connection_events.client_id — a row meant for ONE client: a consent's grant (the connection
--                              as it stands) or withdrawal (`removed`), written by trigger in the
--                              same transaction and under the stream's lock, so position order
--                              stays commit order. NULL: every client that may see it.
--
-- Seeds: `tedi` may ask for GitHub with consent.
--
-- REVERSIBILITY: `0053_connection_consents.down.sql`. Lossy: every consent and targeted row.
SET LOCAL lock_timeout = '3s';

ALTER TABLE rp_clients
    ADD COLUMN consent_connection_providers TEXT[] NOT NULL DEFAULT '{}',
    ADD CONSTRAINT rp_clients_consent_connection_providers CHECK (consent_connection_providers <@ ARRAY['github']::TEXT[]);

CREATE TABLE connection_consents (
    user_id    UUID NOT NULL REFERENCES users (id),
    client_id  TEXT NOT NULL REFERENCES rp_clients (client_id) ON DELETE CASCADE,
    provider   TEXT NOT NULL CHECK (provider IN ('github')),
    granted_at BIGINT NOT NULL,
    PRIMARY KEY (user_id, client_id, provider)
);

ALTER TABLE connection_events ADD COLUMN client_id TEXT;

CREATE FUNCTION connection_consents_event() RETURNS TRIGGER
LANGUAGE plpgsql AS $$
DECLARE
    c connection_consents%ROWTYPE;
    removed BOOLEAN := TG_OP = 'DELETE';
BEGIN
    IF removed THEN c := OLD; ELSE c := NEW; END IF;
    PERFORM pg_advisory_xact_lock(67797878698686);
    INSERT INTO connection_events (user_id, auth_subject, provider, subject, login, display_name, state, broken_reason, linked_at, verified_at, lapses_at, occurred_at, client_id)
    SELECT i.user_id, u.auth_subject, i.provider, i.subject, i.login, i.display_name,
           CASE WHEN removed THEN 'removed' ELSE i.state END,
           CASE WHEN removed THEN NULL ELSE i.broken_reason END,
           i.linked_at, i.verified_at,
           CASE WHEN removed THEN NULL ELSE i.refresh_expires_at END,
           extract(epoch FROM clock_timestamp())::BIGINT, c.client_id
    FROM user_identities i JOIN users u ON u.id = i.user_id
    WHERE i.user_id = c.user_id AND i.provider = c.provider;
    RETURN NULL;
END
$$;

CREATE TRIGGER connection_consents_event
AFTER INSERT OR DELETE ON connection_consents
FOR EACH ROW EXECUTE FUNCTION connection_consents_event();

UPDATE rp_clients SET consent_connection_providers = ARRAY['github'] WHERE client_id = 'tedi';
