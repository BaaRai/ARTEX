-- Migration 0053 (#767 Slice 2): cross-worker trap sharing. When one worker identifies an
-- artifact (a file, a downloaded binary, a payload) as malicious — a poisoned
-- pickle, a prompt-injection payload, a backdoored binary — this records that
-- verdict once per task per artifact, keyed by its content hash. Other workers
-- in the same task consult it before loading an artifact with the same hash or
-- path, and the task cannot be revived (resumed) while a trap is pending: an
-- operator must look at it and clear it first (ClearTaskTrap).
--
-- This is a different axis from the budget circuit breaker (tasks.end_reason =
-- 'budget', #705): a trap is not about spend, so it does not reuse that field
-- or its revival guard. It is checked at the same single admission chokepoint
-- (admitTaskWhen) so every revival path — explicit UI resume, the agent's
-- set_goals/add_intent auto-revival, and task-control resume — is covered
-- without having to repeat the check at each call site (the lesson of #705:
-- a revival path that forgets to check stays a loop).
CREATE TABLE IF NOT EXISTS task_traps (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    artifact_hash TEXT NOT NULL,          -- sha256 hex of the artifact's content
    artifact_path TEXT,                   -- where the worker saw it (optional, for operator review)
    reason        TEXT NOT NULL,          -- human-readable verdict (poisoned pickle, prompt injection, backdoored binary, ...)
    fact_node_id  BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL, -- the fact that first reported it, if any
    reported_by   TEXT,                   -- worker identifier
    cleared       BOOLEAN NOT NULL DEFAULT FALSE,
    cleared_by    TEXT,
    cleared_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, artifact_hash)
);
CREATE INDEX IF NOT EXISTS idx_task_traps_task_pending ON task_traps(task_id) WHERE NOT cleared;
