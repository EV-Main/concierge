-- Lossy: every per-product channel switch is forgotten (each channel reads as on again), and
-- so is the record of which operator sent what to whom. The delivered notifications stay.
SET LOCAL lock_timeout = '3s';

DROP TABLE notification_send_recipients;
DROP TABLE notification_sends;
DROP TABLE notification_channel_switches;
