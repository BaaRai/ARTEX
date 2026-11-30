-- Paper 2007.00017: dynamic, multi-period portfolio optimization. QRT candidates
-- are scheduled across rolling periods with per-period budgets, risk growth and
-- precedence constraints, mirroring dynamic rebalancing of a portfolio.
CREATE TABLE IF NOT EXISTS qrt_dynamic_runs (
    id         BIGSERIAL PRIMARY KEY,
    graph_id   BIGINT NOT NULL REFERENCES qrt_graphs(id) ON DELETE CASCADE,
    qrt_run_id BIGINT REFERENCES qrt_runs(id) ON DELETE SET NULL,
    qdt_run_id BIGINT REFERENCES qrt_qdt_runs(id) ON DELETE SET NULL,
    task_id    BIGINT NOT NULL,
    options    JSONB NOT NULL DEFAULT '{}'::jsonb,
    periods    JSONB NOT NULL DEFAULT '{}'::jsonb,
    budget_used JSONB NOT NULL DEFAULT '{}'::jsonb,
    score      JSONB NOT NULL DEFAULT '{}'::jsonb,
    solver     TEXT NOT NULL DEFAULT '',
    vendor     TEXT NOT NULL DEFAULT '',
    backend    TEXT NOT NULL DEFAULT '',
    warning    TEXT NOT NULL DEFAULT '',
    problem    JSONB,
    result     JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_qrt_dynamic_runs_task ON qrt_dynamic_runs(task_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS qrt_dynamic_entries (
    id            BIGSERIAL PRIMARY KEY,
    dynamic_run_id BIGINT NOT NULL REFERENCES qrt_dynamic_runs(id) ON DELETE CASCADE,
    candidate_key TEXT NOT NULL,
    title         TEXT NOT NULL DEFAULT '',
    period        INTEGER NOT NULL DEFAULT 0,
    cost          DOUBLE PRECISION NOT NULL DEFAULT 0,
    benefit       DOUBLE PRECISION NOT NULL DEFAULT 0,
    value         DOUBLE PRECISION NOT NULL DEFAULT 0,
    wave_hint     INTEGER NOT NULL DEFAULT 0,
    UNIQUE(dynamic_run_id, candidate_key)
);
CREATE INDEX IF NOT EXISTS idx_qrt_dynamic_entries_run ON qrt_dynamic_entries(dynamic_run_id, period, candidate_key);
