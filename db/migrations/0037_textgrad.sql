CREATE TABLE IF NOT EXISTS textgrad_variables (
    id BIGSERIAL PRIMARY KEY,
    variable_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    depends_on JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS textgrad_feedback (
    id BIGSERIAL PRIMARY KEY,
    feedback_id TEXT NOT NULL UNIQUE,
    target TEXT NOT NULL,
    signal TEXT NOT NULL,
    severity DOUBLE PRECISION NOT NULL,
    critique TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_textgrad_feedback_target ON textgrad_feedback(target);

CREATE TABLE IF NOT EXISTS textgrad_reports (
    id BIGSERIAL PRIMARY KEY,
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    variables INTEGER NOT NULL,
    feedbacks INTEGER NOT NULL,
    gradients JSONB NOT NULL,
    patches JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
