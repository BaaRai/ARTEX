ALTER TABLE knowledge_entities
    ADD COLUMN IF NOT EXISTS hilbert_index BIGINT,
    ADD COLUMN IF NOT EXISTS hyperbolic_coords REAL[];
CREATE INDEX IF NOT EXISTS idx_knowledge_entities_hilbert
    ON knowledge_entities(hilbert_index) WHERE hilbert_index IS NOT NULL;

-- Artifact metadata is inert reference data. ARTEX never executes stored PoCs,
-- templates, or exploit files during ingestion or retrieval.
CREATE TABLE IF NOT EXISTS knowledge_artifacts (
    id            BIGSERIAL PRIMARY KEY,
    source_name   TEXT NOT NULL,
    generation    UUID NOT NULL,
    document_id   BIGINT NOT NULL,
    artifact_kind TEXT NOT NULL CHECK (length(artifact_kind) BETWEEN 1 AND 32),
    name          TEXT NOT NULL CHECK (length(name) BETWEEN 1 AND 512),
    uri           TEXT NOT NULL DEFAULT '' CHECK (length(uri) <= 2048),
    sha256        BYTEA CHECK (sha256 IS NULL OR octet_length(sha256)=32),
    metadata      JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (source_name,generation) REFERENCES knowledge_sync_runs(source_name,generation) ON DELETE CASCADE,
    FOREIGN KEY (document_id,source_name,generation)
        REFERENCES knowledge_documents(id,source_name,generation) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_knowledge_artifacts_kind ON knowledge_artifacts(artifact_kind,name);
