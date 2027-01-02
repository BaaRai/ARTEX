-- A chat approval push whose send was refused with a requested wait (e.g.
-- Telegram's retry_after) is not retried before that wait ends, so the
-- bounded send attempts are not burned while the service is still
-- rate-limiting sends (issue #1453).
ALTER TABLE chat_bridge_approvals ADD COLUMN IF NOT EXISTS send_retry_at TIMESTAMPTZ;
