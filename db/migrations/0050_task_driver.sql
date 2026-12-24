-- Who decides a task's tool calls: '' = ARTEX's own planner and workers (every
-- existing task), 'external' = an outside agent, one call at a time, through
-- POST /api/tasks/{id}/driver/call. Such a task starts no planner and no model.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS driver TEXT NOT NULL DEFAULT '';
-- The SHA-256 (hex) of an external task's driver credential: the per-task token
-- the driver route requires besides operator auth. The token itself is shown
-- once, in the create response, and never stored.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS driver_token_hash TEXT NOT NULL DEFAULT '';
