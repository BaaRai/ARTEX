-- Migration 0050: a secret recovered from the target is not a test account the operator or the
-- agent chose. source gains 'target' so those rows can be told apart from
-- source=user and source=agent.
ALTER TABLE task_credentials DROP CONSTRAINT IF EXISTS task_credentials_source_check;
ALTER TABLE task_credentials ADD CONSTRAINT task_credentials_source_check
    CHECK (source IN ('user', 'agent', 'target'));
-- source owns the row and its label. secret_source records who wrote the
-- currently stored password, so an agent-filled operator placeholder keeps
-- source=user for ownership while its secret remains framed as agent-written.
ALTER TABLE task_credentials
    ADD COLUMN IF NOT EXISTS secret_source TEXT NOT NULL DEFAULT 'user';
UPDATE task_credentials
SET secret_source = source
WHERE secret_source = 'user' AND source IN ('agent', 'target');
ALTER TABLE task_credentials DROP CONSTRAINT IF EXISTS task_credentials_secret_source_check;
ALTER TABLE task_credentials ADD CONSTRAINT task_credentials_secret_source_check
    CHECK (secret_source IN ('user', 'agent', 'target'));
