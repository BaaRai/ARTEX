CREATE TABLE IF NOT EXISTS ace_bullets (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    bullet_id TEXT NOT NULL UNIQUE,
    section TEXT NOT NULL,
    text TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    confidence DOUBLE PRECISION NOT NULL,
    helpful INTEGER NOT NULL DEFAULT 0,
    harmful INTEGER NOT NULL DEFAULT 0,
    use_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ace_bullets_section ON ace_bullets(section);

CREATE TABLE IF NOT EXISTS ace_feedback (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    feedback_id TEXT NOT NULL UNIQUE,
    bullet_id TEXT NOT NULL DEFAULT '',
    section TEXT NOT NULL DEFAULT '',
    signal TEXT NOT NULL,
    detail TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ace_feedback_signal ON ace_feedback(signal);

CREATE TABLE IF NOT EXISTS ace_reports (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    task TEXT NOT NULL,
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    compiled_playbook TEXT NOT NULL,
    preserved_count INTEGER NOT NULL DEFAULT 0,
    added_count INTEGER NOT NULL DEFAULT 0,
    updated_count INTEGER NOT NULL DEFAULT 0,
    deltas JSONB NOT NULL,
    bullets JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ace_reports_run ON ace_reports(run_id);
