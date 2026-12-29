-- Per-task enforced rate cap and mutation (loop) pause, set from the create
-- request and passed to the task's egress proxy. NULL means the cap is off,
-- which is the default; an existing row keeps NULL and so keeps today's
-- behaviour. The value is the ratecap config serialized as JSON.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS rate_cap JSONB;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS mutation_cap JSONB;
