-- Retire the `tedi` relying party (seeded in 0052 and 0053): tedi signs its people in itself
-- now and calls this plane for nothing. Its scope `team` goes with it, with every row the two
-- wrote. Its consents go first: their trigger writes a row meant for `tedi` alone, dropped with
-- the others.
--
-- REVERSIBILITY: `0054_retire_tedi.down.sql` seeds both again, empty.
SET LOCAL lock_timeout = '3s';

DELETE FROM connection_consents WHERE client_id = 'tedi';
DELETE FROM connection_events WHERE client_id = 'tedi';
DELETE FROM rp_sessions WHERE client_id = 'tedi';
DELETE FROM rp_codes WHERE client_id = 'tedi';
DELETE FROM catalogs WHERE tenant_id = 'team' OR published_by = 'tedi';
DELETE FROM rp_clients WHERE client_id = 'tedi';
DELETE FROM grants WHERE namespace = 'team';
DELETE FROM scope_members WHERE scope = 'team';
DELETE FROM scope_outbox WHERE scope = 'team';
DELETE FROM scope_catalogs WHERE namespace = 'team';
DELETE FROM scope_approval_policies WHERE scope = 'team';
DELETE FROM tenants WHERE id = 'team';
