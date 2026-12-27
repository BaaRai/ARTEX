-- depends-on: task_traps
-- Bind operator decisions to a specific pending report, including when it reopens.
ALTER TABLE task_traps
    ADD COLUMN IF NOT EXISTS review_version TEXT NOT NULL DEFAULT gen_random_uuid()::text;
