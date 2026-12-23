-- Approval selection checks closed history for deduplication, retry
-- eligibility and the least-recent attempt. Migration 0051 replaced the full
-- (kind, chat_id, pending_id) unique index with a partial one for open rows,
-- so keep those history lookups index-backed as approvals accumulate.
CREATE INDEX IF NOT EXISTS chat_bridge_approvals_history_idx
    ON chat_bridge_approvals(kind, chat_id, pending_id, created_at DESC);

-- Before delivery classification, send-failed could also mean the chat app
-- accepted the message but its response or message-id write was lost. Those
-- rows cannot prove non-delivery, so keep them out of automatic retry.
UPDATE chat_bridge_approvals
SET closed_by='send-ambiguous'
WHERE closed_by='send-failed' AND message_id='';