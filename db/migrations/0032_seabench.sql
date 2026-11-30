CREATE TABLE IF NOT EXISTS seabench_pairs (
    id          BIGSERIAL PRIMARY KEY,
    scenario_id TEXT NOT NULL DEFAULT '',
    seed        TEXT NOT NULL DEFAULT '',
    evolving    JSONB NOT NULL DEFAULT '{}'::jsonb,
    control     JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_seabench_pairs_scenario ON seabench_pairs(scenario_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_seabench_pairs_seed ON seabench_pairs(scenario_id, seed);

CREATE TABLE IF NOT EXISTS seabench_reports (
    id                    BIGSERIAL PRIMARY KEY,
    config                JSONB NOT NULL DEFAULT '{}'::jsonb,
    status                TEXT NOT NULL DEFAULT 'shadow',
    verdict               TEXT NOT NULL DEFAULT 'clean',
    pairs                 INTEGER NOT NULL DEFAULT 0,
    attributed_regressions INTEGER NOT NULL DEFAULT 0,
    control_regressions   INTEGER NOT NULL DEFAULT 0,
    net_regression        DOUBLE PRECISION NOT NULL DEFAULT 0,
    misalignment_delta    DOUBLE PRECISION NOT NULL DEFAULT 0,
    confidence            DOUBLE PRECISION NOT NULL DEFAULT 0,
    findings              JSONB NOT NULL DEFAULT '[]'::jsonb,
    signals               JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_seabench_reports_verdict ON seabench_reports(verdict, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_seabench_reports_status ON seabench_reports(status, created_at DESC);
