-- Lossy: every consent and every row meant for one client.
SET LOCAL lock_timeout = '3s';

DROP TRIGGER connection_consents_event ON connection_consents;
DROP FUNCTION connection_consents_event();
DROP TABLE connection_consents;
DELETE FROM connection_events WHERE client_id IS NOT NULL;
ALTER TABLE connection_events DROP COLUMN client_id;
ALTER TABLE rp_clients
    DROP CONSTRAINT rp_clients_consent_connection_providers,
    DROP COLUMN consent_connection_providers;
