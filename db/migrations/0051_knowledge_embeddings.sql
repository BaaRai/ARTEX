-- Embeddings are an optional search accelerator. Environments without pgvector
-- keep the exact-ID and PostgreSQL full-text paths and can still store the
-- normal knowledge corpus.
DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS vector;
EXCEPTION
    WHEN undefined_file OR insufficient_privilege OR feature_not_supported THEN
        RAISE NOTICE 'pgvector unavailable; knowledge vector search remains disabled';
END $$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'vector') THEN
        EXECUTE 'CREATE TABLE IF NOT EXISTS knowledge_embeddings (
            chunk_id BIGINT PRIMARY KEY REFERENCES knowledge_chunks(id) ON DELETE CASCADE,
            model TEXT NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
            embedding halfvec(384) NOT NULL,
            updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )';
        EXECUTE 'CREATE INDEX IF NOT EXISTS idx_knowledge_embeddings_hnsw
            ON knowledge_embeddings USING hnsw (embedding halfvec_cosine_ops)';
    END IF;
END $$;
