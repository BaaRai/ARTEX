CREATE TABLE IF NOT EXISTS promptbreeder_individuals (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    individual_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    text TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    generation INTEGER NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_promptbreeder_individuals_kind ON promptbreeder_individuals(kind);

CREATE TABLE IF NOT EXISTS promptbreeder_reports (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    task TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    best_task_id TEXT NOT NULL DEFAULT '',
    best_task_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    best_mutation_id TEXT NOT NULL DEFAULT '',
    best_mutation_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_task_gain DOUBLE PRECISION NOT NULL DEFAULT 0,
    last_mutation_gain DOUBLE PRECISION NOT NULL DEFAULT 0,
    breeding_prompt TEXT NOT NULL,
    offspring JSONB NOT NULL,
    individuals JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_promptbreeder_reports_run ON promptbreeder_reports(run_id);
