-- QUARTEX-QDT migration: crypto half-life timelines, migration windows and
-- risk scoring derived from QRT graphs. Fresh installs get the same DDL from
-- schema.sql; this migration upgrades databases that already ran 0016.
CREATE TABLE IF NOT EXISTS qrt_qdt_runs (
    id         BIGSERIAL PRIMARY KEY,
    graph_id   BIGINT NOT NULL REFERENCES qrt_graphs(id) ON DELETE CASCADE,
    qrt_run_id BIGINT REFERENCES qrt_runs(id) ON DELETE SET NULL,
    task_id    BIGINT NOT NULL,
    horizons   JSONB NOT NULL DEFAULT '[]'::jsonb,
    summary    JSONB NOT NULL DEFAULT '{}'::jsonb,
    warning    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_qrt_qdt_runs_task ON qrt_qdt_runs(task_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS qrt_qdt_entries (
    id                     BIGSERIAL PRIMARY KEY,
    qdt_run_id             BIGINT NOT NULL REFERENCES qrt_qdt_runs(id) ON DELETE CASCADE,
    entry_key              TEXT NOT NULL,
    rule_id                TEXT NOT NULL DEFAULT '',
    algorithm              TEXT NOT NULL DEFAULT '',
    asset_ids              JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence               JSONB NOT NULL DEFAULT '[]'::jsonb,
    retention_years        DOUBLE PRECISION NOT NULL DEFAULT 0,
    half_life_years        DOUBLE PRECISION NOT NULL DEFAULT 0,
    decrypt_by_year        DOUBLE PRECISION NOT NULL DEFAULT 0,
    safe_until_year        DOUBLE PRECISION NOT NULL DEFAULT 0,
    migration_deadline_year DOUBLE PRECISION NOT NULL DEFAULT 0,
    lead_time_months       INTEGER NOT NULL DEFAULT 0,
    risk_now               DOUBLE PRECISION NOT NULL DEFAULT 0,
    risk_at_retention      DOUBLE PRECISION NOT NULL DEFAULT 0,
    migration_cost         DOUBLE PRECISION NOT NULL DEFAULT 0,
    window_status          TEXT NOT NULL DEFAULT 'open',
    replacement            TEXT NOT NULL DEFAULT '',
    nist                   JSONB NOT NULL DEFAULT '[]'::jsonb,
    horizon_details        JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(qdt_run_id, entry_key)
);
CREATE INDEX IF NOT EXISTS idx_qrt_qdt_entries_run ON qrt_qdt_entries(qdt_run_id, risk_at_retention DESC);
