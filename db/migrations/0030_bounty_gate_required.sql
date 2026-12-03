-- A bounty's approved host boundary must not be disabled through task metadata.
UPDATE tasks t
SET target_gate = TRUE
FROM bounty_research_tasks b
WHERE b.task_id = t.id AND NOT t.target_gate;

CREATE OR REPLACE FUNCTION enforce_bounty_task_target_gate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NOT NEW.target_gate AND EXISTS (
        SELECT 1 FROM bounty_research_tasks WHERE task_id = NEW.id
    ) THEN
        RAISE EXCEPTION 'target gate is mandatory for bounty tasks' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS bounty_tasks_require_target_gate ON tasks;
CREATE TRIGGER bounty_tasks_require_target_gate
    BEFORE UPDATE OF target_gate ON tasks
    FOR EACH ROW
    WHEN (NOT NEW.target_gate)
    EXECUTE FUNCTION enforce_bounty_task_target_gate();
