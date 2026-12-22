-- The bridge-wide approval rate-limit deadline moves to the bridge row
-- (issue #1453). It used to live only on the refused approval row, so
-- archiving that row's task deleted the only durable copy other tasks'
-- deliveries relied on, and a late wait from a replaced bot could restore
-- a deadline the replacement had cleared. config_identity is a hash of
-- the credential and destination fields of the stored configuration
-- (the bot token and the API address), maintained by SaveChatBridge;
-- approval_cooldown_identity records which configuration the deadline
-- belongs to, so a wait is only ever applied to the bot that received
-- it. Existing rows keep an empty identity until the next save; the
-- per-row send_retry_at of migration 0051 still gates its own pair.
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS config_identity TEXT NOT NULL DEFAULT '';
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_cooldown_until TIMESTAMPTZ;
ALTER TABLE chat_bridges ADD COLUMN IF NOT EXISTS approval_cooldown_identity TEXT NOT NULL DEFAULT '';
-- A claim charges send_attempts before the send, and that counter stays
-- monotonic because closes are fenced by it. A send the service refused
-- with a requested wait, and a claim abandoned before anything was sent
-- because the configuration changed, must not spend one of the five
-- attempts: send_attempts_refunded counts those claims, the attempt cap
-- compares send_attempts minus send_attempts_refunded, and
-- send_attempt_refunded records the last refunded attempt so a retried
-- record or close cannot refund the same claim twice.
ALTER TABLE chat_bridge_approvals ADD COLUMN IF NOT EXISTS send_attempts_refunded INT NOT NULL DEFAULT 0;
ALTER TABLE chat_bridge_approvals ADD COLUMN IF NOT EXISTS send_attempt_refunded INT NOT NULL DEFAULT 0;
