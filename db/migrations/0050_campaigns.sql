-- Multi-target campaigns (#2087, Phase 1): a campaign groups one task per
-- target under shared posture, staggered admission, a concurrency cap and
-- per-target budgets with a campaign ceiling. The campaign row is only the
-- record; tasks stay first-class (task_id is SET NULL on task deletion, and
-- deleting a campaign never deletes tasks). Scope stays per-target: each
-- campaign_targets row carries its own validated exact-host scope.
CREATE TABLE IF NOT EXISTS campaigns (
    id                        BIGSERIAL PRIMARY KEY,
    name                      TEXT NOT NULL DEFAULT '',
    description               TEXT NOT NULL DEFAULT '',
    goal                      TEXT NOT NULL DEFAULT '',
    template_id               BIGINT REFERENCES task_templates(id) ON DELETE SET NULL,
    category_id               BIGINT REFERENCES task_categories(id) ON DELETE SET NULL,
    llm_profile_ids           JSONB NOT NULL DEFAULT '[]',
    intercept_rules           JSONB NOT NULL DEFAULT '[]',
    timeout_seconds           BIGINT NOT NULL DEFAULT 0,
    target_gate               BOOLEAN NOT NULL DEFAULT TRUE,
    turbo                     BOOLEAN NOT NULL DEFAULT FALSE,
    stagger_seconds           BIGINT NOT NULL DEFAULT 0,
    max_concurrent            BIGINT NOT NULL DEFAULT 1,
    per_target_budget_micros  BIGINT NOT NULL DEFAULT 0,
    campaign_budget_micros    BIGINT NOT NULL DEFAULT 0,
    status                    TEXT NOT NULL DEFAULT 'draft',
    pause_reason              TEXT NOT NULL DEFAULT '',
    last_admitted_at          TIMESTAMPTZ,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_campaigns_status ON campaigns(status, id);
DROP TRIGGER IF EXISTS trg_campaigns_upd ON campaigns;
CREATE TRIGGER trg_campaigns_upd BEFORE UPDATE ON campaigns
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS campaign_targets (
    id           BIGSERIAL PRIMARY KEY,
    campaign_id  BIGINT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    position     BIGINT NOT NULL DEFAULT 0,
    target       TEXT NOT NULL,
    scope_kind   TEXT NOT NULL DEFAULT '',
    scope_value  TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL DEFAULT 'pending',
    task_id      BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    -- Retained without a foreign key: deleting the task must not erase its
    -- llm_usage spend from campaign budgets/rollup (the ledger is kept).
    accounting_task_id BIGINT,
    -- Task created paused, scope seeding/launch unfinished (non-runnable).
    admission_pending BOOLEAN NOT NULL DEFAULT false,
    -- Recorded after scope seeding, before launch: distinguishes a launched
    -- task awaiting admission-marker cleanup from one never launched.
    admission_launched BOOLEAN NOT NULL DEFAULT false,
    -- A campaign pause of this target's task failed and must be retried.
    pause_pending BOOLEAN NOT NULL DEFAULT false,
    -- Label the deferred stop records once it succeeds ('' = cleanup only).
    pause_pending_state TEXT NOT NULL DEFAULT '',
    error        TEXT NOT NULL DEFAULT '',
    started_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_campaign_targets_campaign ON campaign_targets(campaign_id, position, id);
CREATE INDEX IF NOT EXISTS idx_campaign_targets_task ON campaign_targets(task_id) WHERE task_id IS NOT NULL;
DROP TRIGGER IF EXISTS trg_campaign_targets_upd ON campaign_targets;
CREATE TRIGGER trg_campaign_targets_upd BEFORE UPDATE ON campaign_targets
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
-- Backfill for databases that created campaign_targets from an earlier
-- draft of this change (schema.sql runs on every startup).
ALTER TABLE campaign_targets ADD COLUMN IF NOT EXISTS accounting_task_id BIGINT;
ALTER TABLE campaign_targets ADD COLUMN IF NOT EXISTS admission_pending BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE campaign_targets ADD COLUMN IF NOT EXISTS admission_launched BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE campaign_targets ADD COLUMN IF NOT EXISTS pause_pending BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE campaign_targets ADD COLUMN IF NOT EXISTS pause_pending_state TEXT NOT NULL DEFAULT '';
UPDATE campaign_targets SET accounting_task_id=task_id
    WHERE accounting_task_id IS NULL AND task_id IS NOT NULL;
