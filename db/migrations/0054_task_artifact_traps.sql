-- Migration 0054: a trap fact names a SHA-256. Sibling workers on the same task must not load
-- that digest again. Other tasks are unaffected.
CREATE TABLE IF NOT EXISTS task_artifact_traps (
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    sha256     TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    fact_id    BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, sha256)
);
