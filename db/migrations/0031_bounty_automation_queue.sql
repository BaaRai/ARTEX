-- Durable queue for automatically discovered paid bug-bounty programs.
CREATE TABLE IF NOT EXISTS bounty_automation_queue (
    provider TEXT NOT NULL CHECK (provider IN ('hackerone','bugcrowd')),
    program_id TEXT NOT NULL,
    program_name TEXT NOT NULL DEFAULT '',
    program_url TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','checking','ready','needs_review','skipped','starting','running','completed','failed')),
    reason TEXT NOT NULL DEFAULT '',
    scope_hash TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    lease_until TIMESTAMPTZ,
    discovered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    checked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, program_id)
);
CREATE INDEX IF NOT EXISTS idx_bounty_automation_queue_work
    ON bounty_automation_queue(status, discovered_at)
    WHERE status IN ('pending','checking','ready','starting');

ALTER TABLE bounty_research_tasks
    ADD COLUMN IF NOT EXISTS authorization_source TEXT NOT NULL DEFAULT 'operator'
    CHECK (authorization_source IN ('operator','explicit_program_policy'));
