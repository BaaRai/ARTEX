-- QUARTEX-QRT migration: persistent crypto dependency graphs, optimization runs
-- and migration candidates with their evidence ledger. Fresh installs get the
-- same DDL from schema.sql; this migration upgrades databases that already ran 0015.
CREATE TABLE IF NOT EXISTS qrt_graphs (
    id             BIGSERIAL PRIMARY KEY,
    task_id        BIGINT NOT NULL,
    exploration_id BIGINT,
    scope          JSONB NOT NULL DEFAULT '{}'::jsonb,
    summary        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_qrt_graphs_task ON qrt_graphs(task_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS qrt_nodes (
    id                  BIGSERIAL PRIMARY KEY,
    graph_id            BIGINT NOT NULL REFERENCES qrt_graphs(id) ON DELETE CASCADE,
    node_key            TEXT NOT NULL,
    kind                TEXT NOT NULL,
    label               TEXT NOT NULL,
    payload             JSONB NOT NULL DEFAULT '{}'::jsonb,
    pqc                 JSONB NOT NULL DEFAULT '[]'::jsonb,
    score               DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence            JSONB NOT NULL DEFAULT '[]'::jsonb,
    asset_ids           JSONB NOT NULL DEFAULT '[]'::jsonb,
    exploration_node_id BIGINT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(graph_id, node_key)
);
CREATE INDEX IF NOT EXISTS idx_qrt_nodes_graph_kind ON qrt_nodes(graph_id, kind);

CREATE TABLE IF NOT EXISTS qrt_edges (
    id        BIGSERIAL PRIMARY KEY,
    graph_id  BIGINT NOT NULL REFERENCES qrt_graphs(id) ON DELETE CASCADE,
    src_key   TEXT NOT NULL,
    dst_key   TEXT NOT NULL,
    rel       TEXT NOT NULL,
    weight    DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence  JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(graph_id, src_key, dst_key, rel)
);
CREATE INDEX IF NOT EXISTS idx_qrt_edges_graph ON qrt_edges(graph_id, src_key, rel);

CREATE TABLE IF NOT EXISTS qrt_runs (
    id         BIGSERIAL PRIMARY KEY,
    graph_id   BIGINT NOT NULL REFERENCES qrt_graphs(id) ON DELETE CASCADE,
    task_id    BIGINT NOT NULL,
    mode       TEXT NOT NULL,
    vendor     TEXT NOT NULL DEFAULT '',
    backend    TEXT NOT NULL DEFAULT '',
    solver     TEXT NOT NULL DEFAULT '',
    problem    JSONB NOT NULL DEFAULT '{}'::jsonb,
    result     JSONB NOT NULL DEFAULT '{}'::jsonb,
    selected   JSONB NOT NULL DEFAULT '[]'::jsonb,
    warning    TEXT NOT NULL DEFAULT '',
    score      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_qrt_runs_task ON qrt_runs(task_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS qrt_candidates (
    id            BIGSERIAL PRIMARY KEY,
    run_id        BIGINT NOT NULL REFERENCES qrt_runs(id) ON DELETE CASCADE,
    candidate_key TEXT NOT NULL,
    title         TEXT NOT NULL,
    summary       TEXT NOT NULL DEFAULT '',
    benefit       DOUBLE PRECISION NOT NULL DEFAULT 0,
    cost          DOUBLE PRECISION NOT NULL DEFAULT 0,
    score_value   DOUBLE PRECISION NOT NULL DEFAULT 0,
    asset_ids     JSONB NOT NULL DEFAULT '[]'::jsonb,
    algorithm_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    evidence      JSONB NOT NULL DEFAULT '[]'::jsonb,
    intent        TEXT NOT NULL DEFAULT '',
    nist          JSONB NOT NULL DEFAULT '[]'::jsonb,
    priority      INTEGER NOT NULL DEFAULT 5,
    selected      BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(run_id, candidate_key)
);
CREATE INDEX IF NOT EXISTS idx_qrt_candidates_run ON qrt_candidates(run_id, selected DESC, score_value DESC);
