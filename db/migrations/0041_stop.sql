CREATE TABLE IF NOT EXISTS stop_programs (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    program_id TEXT NOT NULL UNIQUE,
    level TEXT NOT NULL,
    text TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    generation INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_stop_programs_level ON stop_programs(level);

CREATE TABLE IF NOT EXISTS stop_reports (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    task TEXT NOT NULL,
    utility TEXT NOT NULL DEFAULT '',
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    best_solver_id TEXT NOT NULL DEFAULT '',
    best_solver_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    best_improver_id TEXT NOT NULL DEFAULT '',
    best_improver_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_solver_gain DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_improver_gain DOUBLE PRECISION NOT NULL DEFAULT 0,
    improvement_prompt TEXT NOT NULL,
    offspring JSONB NOT NULL,
    programs JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_stop_reports_run ON stop_reports(run_id);
