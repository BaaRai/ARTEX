-- Ordered deterministic goal list for Task Templates (#1403). Existing rows
-- keep today's behavior with an empty list and still use LLM decomposition.
ALTER TABLE task_templates ADD COLUMN IF NOT EXISTS goals JSONB NOT NULL DEFAULT '[]'::jsonb;
