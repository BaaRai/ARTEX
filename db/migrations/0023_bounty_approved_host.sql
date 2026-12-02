-- Persist the exact operator-approved hostname used by the hard network gate.
-- Empty legacy values fail closed until the bounty is reviewed and recreated.
ALTER TABLE bounty_research_tasks
    ADD COLUMN IF NOT EXISTS approved_host TEXT NOT NULL DEFAULT '';
