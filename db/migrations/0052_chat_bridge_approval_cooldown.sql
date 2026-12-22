-- The bridge-wide approval rate-limit deadline moves to the bridge row
-- (issue #1453). It used to live only on the refused approval row, so
-- archiving that row's task deleted the only durable copy other tasks'
-- deliveries relied on, and a late wait from a replaced bot could restore
-- a deadline the replacement had cleared. config_identity is a hash of the
-- stored configuration (which carries the bot token), maintained by
-- SaveChatBridge; approval_cooldown_identity records which configuration
-- the deadline belongs to, so a wait is only ever applied to the bot that
-- received it. Existing rows keep an empty identity until the next save;
-- the per-row send_retry_at of migration 0051 still gates its own pair.
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS config_identity TEXT NOT NULL DEFAULT '';
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_cooldown_until TIMESTAMPTZ;
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_cooldown_identity TEXT NOT NULL DEFAULT '';
