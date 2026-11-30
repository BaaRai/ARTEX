CREATE TABLE IF NOT EXISTS rrsi_rounds (
    id             BIGSERIAL PRIMARY KEY,
    round          INTEGER NOT NULL DEFAULT 0,
    config         JSONB NOT NULL DEFAULT '{}'::jsonb,
    budget         INTEGER NOT NULL DEFAULT 0,
    budget_used    INTEGER NOT NULL DEFAULT 0,
    selected       JSONB NOT NULL DEFAULT '[]'::jsonb,
    rejected       JSONB NOT NULL DEFAULT '[]'::jsonb,
    critiques      JSONB NOT NULL DEFAULT '[]'::jsonb,
    regularization JSONB NOT NULL DEFAULT '{}'::jsonb,
    status         TEXT NOT NULL DEFAULT 'shadow',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rrsi_rounds_round ON rrsi_rounds(round, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_rrsi_rounds_status ON rrsi_rounds(status, created_at DESC);

CREATE TABLE IF NOT EXISTS rrsi_budget_runs (
    id           BIGSERIAL PRIMARY KEY,
    rounds       INTEGER NOT NULL DEFAULT 0,
    schedule     JSONB NOT NULL DEFAULT '[]'::jsonb,
    total_selected INTEGER NOT NULL DEFAULT 0,
    total_rejected INTEGER NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rrsi_budget_runs_created ON rrsi_budget_runs(created_at DESC);
