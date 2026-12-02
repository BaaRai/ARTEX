-- Associates manually approved bug-bounty work with the exact program and scope
-- snapshot used to create the task. Used only for the bounty-specific run cap.
CREATE TABLE IF NOT EXISTS bounty_research_tasks (
    task_id BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider IN ('hackerone','bugcrowd')),
    program_id TEXT NOT NULL,
    program_name TEXT NOT NULL,
    program_url TEXT NOT NULL,
    reward_currency TEXT NOT NULL DEFAULT '',
    reward_min_cents BIGINT NOT NULL DEFAULT 0 CHECK (reward_min_cents >= 0),
    reward_max_cents BIGINT NOT NULL DEFAULT 0 CHECK (reward_max_cents >= 0),
    scope_hash TEXT NOT NULL,
    scope_snapshot JSONB NOT NULL,
    policy_snapshot TEXT NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_bounty_research_tasks_program
    ON bounty_research_tasks(provider, program_id);
