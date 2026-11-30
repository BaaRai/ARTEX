CREATE TABLE IF NOT EXISTS dspy_signatures (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    signature_id TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    inputs JSONB NOT NULL,
    outputs JSONB NOT NULL,
    instruction TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS dspy_modules (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    module_id TEXT NOT NULL UNIQUE,
    signature_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    prompt TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    demonstrations JSONB NOT NULL DEFAULT '[]'::jsonb,
    source TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dspy_modules_signature ON dspy_modules(signature_id);

CREATE TABLE IF NOT EXISTS dspy_examples (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    example_id TEXT NOT NULL UNIQUE,
    signature_id TEXT NOT NULL,
    input TEXT NOT NULL,
    output TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dspy_examples_signature ON dspy_examples(signature_id);

CREATE TABLE IF NOT EXISTS dspy_reports (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    task TEXT NOT NULL,
    metric TEXT NOT NULL DEFAULT '',
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    compiled_prompt TEXT NOT NULL,
    selections JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_dspy_reports_run ON dspy_reports(run_id);
