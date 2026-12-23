-- Let a replacement connection push a fresh approval for a still-pending
-- request after the old connection's row was closed.
--
-- The original UNIQUE(kind, chat_id, pending_id) made every closed row a
-- permanent deduplication tombstone, so the replacement could never send a
-- new button. Keep uniqueness only among open rows; closed rows stay as
-- history and their nonces remain unusable.
ALTER TABLE chat_bridge_approvals
    DROP CONSTRAINT IF EXISTS chat_bridge_approvals_kind_chat_id_pending_id_key;
DROP INDEX IF EXISTS chat_bridge_approvals_kind_chat_id_pending_id_key;
CREATE UNIQUE INDEX IF NOT EXISTS chat_bridge_approvals_open_push_idx
    ON chat_bridge_approvals(kind, chat_id, pending_id)
    WHERE closed_at IS NULL;