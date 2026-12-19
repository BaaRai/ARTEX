-- Ordered deterministic goal list for Task Templates (#1403). Existing rows
-- keep today's behavior with an empty list and still use LLM decomposition.
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS goals JSONB NOT NULL DEFAULT '[]'::jsonb;
-- Pending template goals for a task that has not been admitted yet; cleared when
-- taken for seeding so a server restart does not lose or re-seed them.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS seed_goals JSONB NOT NULL DEFAULT '[]'::jsonb;
