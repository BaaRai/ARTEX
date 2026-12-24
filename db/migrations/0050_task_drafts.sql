-- Draft tasks (issue #1590): a task can be prepared and reviewed before any of
-- it runs. 'draft' is a pre-run state: the task is never seeded, decomposed,
-- admitted, scheduled or handed to a worker until POST /api/tasks/{id}/start
-- moves it to 'created' in one guarded statement. Everything that already treats
-- a non-terminal task as live checks for this state explicitly.
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_status_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_status_check
    CHECK (status IN ('draft','created','running','paused','done','failed','timeout'));

-- Drafts are listed beside live tasks, and the planner/recovery sweeps ask for
-- every non-terminal task, so keep the status index usable for the new value.
CREATE INDEX IF NOT EXISTS idx_tasks_drafts ON tasks(created_at DESC)
    WHERE status = 'draft' AND deleted_at IS NULL;
