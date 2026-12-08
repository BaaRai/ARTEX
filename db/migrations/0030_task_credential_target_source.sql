-- A secret recovered from the target is not a test account the operator or the
-- agent chose. source gains 'target' so those rows can be told apart from
-- source=user and source=agent.
ALTER TABLE task_credentials DROP CONSTRAINT IF EXISTS task_credentials_source_check;
ALTER TABLE task_credentials ADD CONSTRAINT task_credentials_source_check
    CHECK (source IN ('user', 'agent', 'target'));
