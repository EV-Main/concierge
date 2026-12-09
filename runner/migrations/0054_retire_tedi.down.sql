SET LOCAL lock_timeout = '3s';

INSERT INTO tenants (id, namespace, granting_seats_hold_all, created_at, display_name)
VALUES ('team', 'team', FALSE, extract(epoch FROM now())::BIGINT, 'Team tasks');

INSERT INTO rp_clients (client_id, audience, redirect_uris, tenant_id, created_at, staff_connection_providers, consent_connection_providers)
VALUES ('tedi', 'tedi', '{}', 'team', extract(epoch FROM now())::BIGINT, ARRAY['github'], ARRAY['github']);
