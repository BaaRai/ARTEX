-- Tasks parked until a Claude subscription usage window resets (claude-oauth
-- quota). The idempotent schema supplies the same DDL; this migration records
-- the feature version.
CREATE TABLE IF NOT EXISTS task_llm_waits (
    task_id     BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    wait_until  TIMESTAMPTZ NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
