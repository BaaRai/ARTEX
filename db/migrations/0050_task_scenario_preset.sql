-- Scenario preset (#2085): the named bundle of existing knobs (noise profile,
-- Turbo/approvals, timeout, run budgets) a task was created with, plus the
-- final bundle values recorded for audit. ''/NULL (the default) = no preset,
-- so existing tasks keep today's behavior byte for byte. A preset never
-- changes scope, target authorization or egress policy.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scenario_preset TEXT NOT NULL DEFAULT '';
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scenario_preset_customized BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS scenario_preset_bundle JSONB;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'tasks_scenario_preset_check'
    ) THEN
        ALTER TABLE tasks ADD CONSTRAINT tasks_scenario_preset_check
            CHECK (scenario_preset IN ('', 'lab', 'client', 'bug_bounty'));
    END IF;
END $$;
