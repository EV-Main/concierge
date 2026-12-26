-- Lossy: every per-product channel switch is forgotten (each channel reads as on again).
-- `notification_sends` and `notification_send_recipients` stay on purpose: they are the
-- audit trail of what operators sent to whom, and the previous binary does not read them.
SET LOCAL lock_timeout = '3s';

DROP TABLE notification_channel_switches;
