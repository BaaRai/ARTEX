CREATE TABLE IF NOT EXISTS anchorgui_anchors (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    anchor_id TEXT NOT NULL UNIQUE,
    step_id TEXT NOT NULL,
    signal TEXT NOT NULL,
    mismatch_score DOUBLE PRECISION NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    evidence_ref TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_anchorgui_anchors_signal ON anchorgui_anchors(signal);

CREATE TABLE IF NOT EXISTS anchorgui_strategies (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    strategy_id TEXT NOT NULL UNIQUE,
    task_pattern TEXT NOT NULL DEFAULT '',
    rule TEXT NOT NULL,
    evidence_step_ids JSONB NOT NULL,
    confidence DOUBLE PRECISION NOT NULL,
    use_count INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_anchorgui_strategies_pattern ON anchorgui_strategies(task_pattern);

CREATE TABLE IF NOT EXISTS anchorgui_reports (
    id BIGSERIAL PRIMARY KEY,
    run_id TEXT NOT NULL,
    task TEXT NOT NULL,
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    context TEXT NOT NULL DEFAULT '',
    intra_trial JSONB NOT NULL,
    cross_trial JSONB NOT NULL,
    focused_steps JSONB NOT NULL,
    evidence_count INTEGER NOT NULL DEFAULT 0,
    compressed_count INTEGER NOT NULL DEFAULT 0,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_anchorgui_reports_run ON anchorgui_reports(run_id);
