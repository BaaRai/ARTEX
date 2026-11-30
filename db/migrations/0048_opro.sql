CREATE TABLE IF NOT EXISTS opro_candidates (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    candidate_id TEXT NOT NULL UNIQUE,
    round INTEGER NOT NULL,
    text TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_opro_candidates_round ON opro_candidates(round);

CREATE TABLE IF NOT EXISTS opro_reports (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    task TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    constraints JSONB NOT NULL,
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    best_candidate_id TEXT NOT NULL DEFAULT '',
    best_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_gain DOUBLE PRECISION NOT NULL DEFAULT 0,
    prompt TEXT NOT NULL,
    proposals JSONB NOT NULL,
    candidates JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_opro_reports_run ON opro_reports(run_id);
