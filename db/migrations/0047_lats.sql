CREATE TABLE IF NOT EXISTS lats_nodes (
    id BIGSERIAL PRIMARY KEY,
    search_id TEXT NOT NULL,
    node_id TEXT NOT NULL UNIQUE,
    parent_id TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    thought TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    reflection TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_lats_nodes_parent ON lats_nodes(parent_id);

CREATE TABLE IF NOT EXISTS lats_feedback (
    id BIGSERIAL PRIMARY KEY,
    feedback_id TEXT NOT NULL UNIQUE,
    search_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    outcome TEXT NOT NULL,
    score DOUBLE PRECISION NOT NULL,
    evidence TEXT NOT NULL DEFAULT '',
    reflection TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_lats_feedback_node ON lats_feedback(node_id);

CREATE TABLE IF NOT EXISTS lats_reports (
    id BIGSERIAL PRIMARY KEY,
    search_id TEXT NOT NULL,
    task TEXT NOT NULL,
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    best_node_id TEXT NOT NULL DEFAULT '',
    best_value DOUBLE PRECISION NOT NULL DEFAULT 0,
    nodes INTEGER NOT NULL,
    feedbacks INTEGER NOT NULL,
    selected_path JSONB NOT NULL,
    best_path JSONB NOT NULL,
    evaluations JSONB NOT NULL,
    visits JSONB NOT NULL,
    backpropagation JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_lats_reports_search ON lats_reports(search_id);
