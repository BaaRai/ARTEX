-- 0038: decision_ledger — append-only audit of every decided intercept.
-- A trigger on intercept_pending snapshots the row at the moment it is (or is
-- born) resolved, so the tool input, audit detail and who-decided metadata
-- survive any later rewrite or delete of the pending row. Covers every resolve
-- writer: human decide (ResolveInterceptBy), timeouts and rule settles
-- (DecideInterceptPending), task-deleted system denies and target requests
-- (target_pins), plus rows inserted already final by rule matches.

CREATE TABLE IF NOT EXISTS decision_ledger (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    pending_id       BIGINT NOT NULL,
    task_id          TEXT,
    conversation_id  BIGINT,
    agent_name       TEXT NOT NULL DEFAULT '',
    tool_name        TEXT NOT NULL DEFAULT '',
    tool_input       JSONB,
    rule_id          BIGINT,
    decision_source  TEXT NOT NULL DEFAULT '',
    decided_by       TEXT NOT NULL DEFAULT '',
    approver         TEXT NOT NULL DEFAULT '',
    approver_addr    TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL CHECK (status IN ('allowed', 'denied', 'timeout')),
    effective_action TEXT NOT NULL DEFAULT '',
    reason           TEXT NOT NULL DEFAULT '',
    audit            JSONB,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    logged_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_decision_ledger_decided_at ON decision_ledger (decided_at DESC);
CREATE INDEX IF NOT EXISTS idx_decision_ledger_task_id    ON decision_ledger (task_id, decided_at DESC);

CREATE OR REPLACE FUNCTION decision_ledger_on_resolve() RETURNS trigger AS $$
BEGIN
    INSERT INTO decision_ledger (
        pending_id, task_id, conversation_id, agent_name, tool_name, tool_input,
        rule_id, decision_source, decided_by, approver, approver_addr,
        status, effective_action, reason, audit, created_at, decided_at
    ) VALUES (
        NEW.id, NEW.task_id, NEW.conversation_id, NEW.agent_name, NEW.tool_name, NEW.tool_input,
        NEW.rule_id, NEW.decision_source, NEW.decided_by,
        COALESCE(NEW.audit ->> 'approver', ''),
        COALESCE(NEW.audit ->> 'approver_addr', ''),
        NEW.status,
        COALESCE(NEW.audit ->> 'effective_action', ''),
        COALESCE(NEW.audit ->> 'decision_reason', NEW.reason, ''),
        NEW.audit,
        NEW.created_at,
        COALESCE(NEW.decided_at, now())
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- Updates that leave 'pending' (human/judge/system/timeouts, task deletion).
DROP TRIGGER IF EXISTS trg_decision_ledger ON intercept_pending;
CREATE TRIGGER trg_decision_ledger
    AFTER UPDATE ON intercept_pending
    FOR EACH ROW
    WHEN (OLD.status = 'pending' AND NEW.status <> 'pending')
    EXECUTE FUNCTION decision_ledger_on_resolve();

-- Rows born already final (rule allow/deny logged via CreateDecidedIntercept).
-- A task-archive restore re-inserts rows decided (and logged) before the
-- archive; it sets artex.ledger_skip='1' for those so they are not logged twice.
DROP TRIGGER IF EXISTS trg_decision_ledger_ins ON intercept_pending;
CREATE TRIGGER trg_decision_ledger_ins
    AFTER INSERT ON intercept_pending
    FOR EACH ROW
    WHEN (NEW.status <> 'pending' AND current_setting('artex.ledger_skip', true) IS DISTINCT FROM '1')
    EXECUTE FUNCTION decision_ledger_on_resolve();
