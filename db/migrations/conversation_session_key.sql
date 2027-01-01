-- Immutable per-conversation session key decoupling on-disk transcripts,
-- session workspaces, and spill directories from numeric conversation IDs.
-- Existing rows keep '' and fall back to the legacy "conv-<id>" key.
ALTER TABLE conversations ADD COLUMN IF NOT EXISTS session_key TEXT NOT NULL DEFAULT '';
