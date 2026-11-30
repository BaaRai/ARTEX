CREATE TABLE IF NOT EXISTS token_metrics (
    id                BIGSERIAL PRIMARY KEY,
    task_id           TEXT NOT NULL DEFAULT '',
    exploration_id    BIGINT NOT NULL DEFAULT 0,
    worker            TEXT NOT NULL DEFAULT '',
    model             TEXT NOT NULL DEFAULT '',
    profile_name      TEXT NOT NULL DEFAULT '',
    local_in          INTEGER NOT NULL DEFAULT 0,
    local_out         INTEGER NOT NULL DEFAULT 0,
    actual_in         INTEGER NOT NULL DEFAULT 0,
    actual_out        INTEGER NOT NULL DEFAULT 0,
    delta_in          INTEGER NOT NULL DEFAULT 0,
    delta_out         INTEGER NOT NULL DEFAULT 0,
    delta_pct         DOUBLE PRECISION NOT NULL DEFAULT 0,
    saving_pct        DOUBLE PRECISION NOT NULL DEFAULT 0,
    cache_read        INTEGER NOT NULL DEFAULT 0,
    cache_write       INTEGER NOT NULL DEFAULT 0,
    rag_tokens        INTEGER NOT NULL DEFAULT 0,
    compaction_saved  INTEGER NOT NULL DEFAULT 0,
    prompt_version    TEXT NOT NULL DEFAULT '',
    rag_enabled       BOOLEAN NOT NULL DEFAULT false,
    cache_hit         BOOLEAN NOT NULL DEFAULT false,
    status            TEXT NOT NULL DEFAULT 'ok',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_token_metrics_task ON token_metrics(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_token_metrics_model ON token_metrics(model, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_token_metrics_prompt ON token_metrics(prompt_version, created_at DESC);

CREATE TABLE IF NOT EXISTS token_quality_events (
    id          BIGSERIAL PRIMARY KEY,
    task_id     TEXT NOT NULL DEFAULT '',
    metric_id   BIGINT NOT NULL DEFAULT 0,
    label       TEXT NOT NULL,
    score       DOUBLE PRECISION NOT NULL DEFAULT 0,
    reason      TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'manual',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_token_quality_task ON token_quality_events(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_token_quality_label ON token_quality_events(label, created_at DESC);

CREATE TABLE IF NOT EXISTS rag_documents (
    id           BIGSERIAL PRIMARY KEY,
    doc_key      TEXT NOT NULL,
    title        TEXT NOT NULL DEFAULT '',
    source       TEXT NOT NULL DEFAULT '',
    tags         JSONB NOT NULL DEFAULT '[]'::jsonb,
    content_hash TEXT NOT NULL DEFAULT '',
    chunk_count  INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'active',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(doc_key)
);
CREATE INDEX IF NOT EXISTS idx_rag_documents_status ON rag_documents(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS rag_chunks (
    id          BIGSERIAL PRIMARY KEY,
    document_id BIGINT NOT NULL,
    ordinal     INTEGER NOT NULL,
    chunk_key   TEXT NOT NULL,
    text        TEXT NOT NULL DEFAULT '',
    embedding   JSONB NOT NULL DEFAULT '[]'::jsonb,
    tokens      INTEGER NOT NULL DEFAULT 0,
    hash        TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(chunk_key),
    UNIQUE(document_id, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_document ON rag_chunks(document_id, ordinal);
CREATE INDEX IF NOT EXISTS idx_rag_chunks_hash ON rag_chunks(hash);
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
        EXECUTE 'ALTER TABLE rag_chunks ADD COLUMN IF NOT EXISTS embedding_vector vector(128)';
        EXECUTE 'CREATE INDEX IF NOT EXISTS idx_rag_chunks_vector ON rag_chunks USING hnsw (embedding_vector vector_cosine_ops)';
    END IF;
END $$;

CREATE TABLE IF NOT EXISTS rag_query_stats (
    id           BIGSERIAL PRIMARY KEY,
    task_id      TEXT NOT NULL DEFAULT '',
    query_hash   TEXT NOT NULL,
    mode         TEXT NOT NULL DEFAULT 'hybrid',
    result_count INTEGER NOT NULL DEFAULT 0,
    score        DOUBLE PRECISION NOT NULL DEFAULT 0,
    tokens       INTEGER NOT NULL DEFAULT 0,
    cache_hit    BOOLEAN NOT NULL DEFAULT false,
    latency_ms   INTEGER NOT NULL DEFAULT 0,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_rag_query_stats_task ON rag_query_stats(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_rag_query_stats_hash ON rag_query_stats(query_hash, created_at DESC);

CREATE TABLE IF NOT EXISTS prompt_cache_entries (
    id             BIGSERIAL PRIMARY KEY,
    cache_key      TEXT NOT NULL,
    model          TEXT NOT NULL DEFAULT '',
    profile_name   TEXT NOT NULL DEFAULT '',
    task_id        TEXT NOT NULL DEFAULT '',
    prompt_version TEXT NOT NULL DEFAULT '',
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    hit_count      INTEGER NOT NULL DEFAULT 0,
    miss_count     INTEGER NOT NULL DEFAULT 0,
    saved_tokens   INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(cache_key)
);
CREATE INDEX IF NOT EXISTS idx_prompt_cache_entries_task ON prompt_cache_entries(task_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_prompt_cache_entries_model ON prompt_cache_entries(model, updated_at DESC);

CREATE TABLE IF NOT EXISTS semantic_cache_entries (
    id          BIGSERIAL PRIMARY KEY,
    cache_key   TEXT NOT NULL,
    namespace   TEXT NOT NULL DEFAULT '',
    query       TEXT NOT NULL DEFAULT '',
    answer      TEXT NOT NULL DEFAULT '',
    score       DOUBLE PRECISION NOT NULL DEFAULT 0,
    tokens      INTEGER NOT NULL DEFAULT 0,
    hit_count   INTEGER NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(namespace, cache_key)
);
CREATE INDEX IF NOT EXISTS idx_semantic_cache_entries_namespace ON semantic_cache_entries(namespace, updated_at DESC);

CREATE TABLE IF NOT EXISTS learning_samples (
    id             BIGSERIAL PRIMARY KEY,
    task_id        TEXT NOT NULL DEFAULT '',
    metric_id      BIGINT NOT NULL DEFAULT 0,
    prompt_version TEXT NOT NULL DEFAULT '',
    quality_label  TEXT NOT NULL DEFAULT '',
    local_tokens   INTEGER NOT NULL DEFAULT 0,
    actual_tokens  INTEGER NOT NULL DEFAULT 0,
    delta_pct      DOUBLE PRECISION NOT NULL DEFAULT 0,
    rag_enabled    BOOLEAN NOT NULL DEFAULT false,
    cache_hit      BOOLEAN NOT NULL DEFAULT false,
    accepted       BOOLEAN NOT NULL DEFAULT false,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_learning_samples_task ON learning_samples(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_learning_samples_prompt ON learning_samples(prompt_version, created_at DESC);

CREATE TABLE IF NOT EXISTS learning_insights (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT NOT NULL,
    rule_condition TEXT NOT NULL DEFAULT '',
    action         TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'shadow',
    confidence     DOUBLE PRECISION NOT NULL DEFAULT 0,
    evaluations    INTEGER NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    promoted_at    TIMESTAMPTZ,
    UNIQUE(name)
);
CREATE INDEX IF NOT EXISTS idx_learning_insights_status ON learning_insights(status, confidence DESC);
