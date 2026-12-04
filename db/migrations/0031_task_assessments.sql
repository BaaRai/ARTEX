-- 0031: task_assessments — operator-provided F9 assessment guidance (onda 5.3).
-- One row per task (upserted via PUT /api/tasks/{id}/assessment); feeds the
-- planner's ASSESSMENT GUIDANCE block (Assessment.Brief()) and the per-task
-- TAREFA.md brief. Operator content is binding context, not derived data:
-- prompt bytes stay identical when no row exists. known_creds is sealed at
-- rest (secretColumn pattern) because credential notes can carry tokens;
-- the other JSONB lists stay plain.
--
-- rollback:
--   DROP TABLE IF EXISTS task_assessments;

CREATE TABLE IF NOT EXISTS task_assessments (
    task_id        BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    risk_areas     TEXT    NOT NULL DEFAULT '',
    avoid_lists    JSONB   NOT NULL DEFAULT '[]',
    known_creds    JSONB   NOT NULL DEFAULT '[]',
    prior_findings JSONB   NOT NULL DEFAULT '[]',
    api_specs      JSONB   NOT NULL DEFAULT '[]',
    specs_notes    TEXT    NOT NULL DEFAULT '',
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);