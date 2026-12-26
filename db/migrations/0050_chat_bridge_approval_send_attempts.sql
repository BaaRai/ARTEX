-- A chat approval push whose send failed is retried a bounded number of
-- times (issue #1453). send_attempts counts the sends of a row, starting at
-- the first; existing rows have had one.
ALTER TABLE chat_bridge_approvals ADD COLUMN IF NOT EXISTS send_attempts INT NOT NULL DEFAULT 1;
