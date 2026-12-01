-- Lossy: every sealed grant (connections read `linked` again), the connection stream, and
-- `team`/`tedi` with every row they wrote.
SET LOCAL lock_timeout = '3s';

DROP TRIGGER user_identities_connection_event ON user_identities;
DROP FUNCTION user_identities_connection_event();
DROP TABLE connection_events;

DELETE FROM rp_sessions WHERE client_id = 'tedi';
DELETE FROM rp_codes WHERE client_id = 'tedi';
DELETE FROM catalogs WHERE tenant_id = 'team';
DELETE FROM rp_clients WHERE client_id = 'tedi';
DELETE FROM grants WHERE namespace = 'team';
DELETE FROM scope_members WHERE scope = 'team';
DELETE FROM scope_outbox WHERE scope = 'team';
DELETE FROM scope_catalogs WHERE namespace = 'team';
DELETE FROM tenants WHERE id = 'team';

ALTER TABLE rp_clients
    DROP CONSTRAINT rp_clients_redirect_uris_count,
    ADD CONSTRAINT rp_clients_redirect_uris_count CHECK (cardinality(redirect_uris) BETWEEN 1 AND 16),
    DROP COLUMN staff_connection_providers;

DROP INDEX user_identities_one_github;

ALTER TABLE user_identities
    DROP COLUMN login,
    DROP COLUMN display_name,
    DROP COLUMN state,
    DROP COLUMN access_sealed,
    DROP COLUMN access_expires_at,
    DROP COLUMN refresh_sealed,
    DROP COLUMN refresh_expires_at,
    DROP COLUMN granted_at,
    DROP COLUMN verified_at,
    DROP COLUMN broken_reason;
