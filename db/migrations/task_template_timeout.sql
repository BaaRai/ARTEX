-- A task template can keep the task timeout (#2823). 0 = the template sets none,
-- so existing templates stay as they are. schema.sql carries the same column.
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS timeout_minutes INTEGER NOT NULL DEFAULT 0 CHECK (timeout_minutes >= 0);
