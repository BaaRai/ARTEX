CREATE TABLE IF NOT EXISTS knowledge_sources (
    name              TEXT PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    kind              TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 32),
    url               TEXT NOT NULL CHECK (length(url) BETWEEN 1 AND 2048),
    license_note      TEXT NOT NULL DEFAULT '' CHECK (length(license_note) <= 128),
    schedule          TEXT NOT NULL DEFAULT '' CHECK (length(schedule) <= 100),
    enabled           BOOLEAN NOT NULL DEFAULT true,
    active_generation UUID,
    cursor            TEXT NOT NULL DEFAULT '' CHECK (length(cursor) <= 2048),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_knowledge_sources_upd ON knowledge_sources;
CREATE TRIGGER trg_knowledge_sources_upd BEFORE UPDATE ON knowledge_sources
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS knowledge_sync_runs (
    generation   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_name  TEXT NOT NULL REFERENCES knowledge_sources(name) ON DELETE CASCADE,
    state        TEXT NOT NULL CHECK (state IN ('running','complete','partial','failed')),
    cursor       TEXT NOT NULL DEFAULT '' CHECK (length(cursor) <= 2048),
    documents    BIGINT NOT NULL DEFAULT 0 CHECK (documents >= 0),
    chunks       BIGINT NOT NULL DEFAULT 0 CHECK (chunks >= 0),
    error        TEXT NOT NULL DEFAULT '' CHECK (length(error) <= 2048),
    started_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at  TIMESTAMPTZ,
    UNIQUE (source_name, generation)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_runs_source_started
    ON knowledge_sync_runs(source_name, started_at DESC);

CREATE TABLE IF NOT EXISTS knowledge_documents (
    id           BIGSERIAL PRIMARY KEY,
    source_name  TEXT NOT NULL REFERENCES knowledge_sources(name) ON DELETE CASCADE,
    generation   UUID NOT NULL REFERENCES knowledge_sync_runs(generation) ON DELETE CASCADE,
    external_id  TEXT NOT NULL CHECK (length(external_id) BETWEEN 1 AND 512),
    title        TEXT NOT NULL DEFAULT '' CHECK (length(title) <= 512),
    url          TEXT NOT NULL DEFAULT '' CHECK (length(url) <= 2048),
    content_type TEXT NOT NULL DEFAULT 'text/plain' CHECK (length(content_type) <= 128),
    content      TEXT NOT NULL CHECK (octet_length(content) <= 16777216),
    content_hash BYTEA NOT NULL CHECK (octet_length(content_hash) = 32),
    modified_at  TIMESTAMPTZ,
    fetched_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_name, generation, external_id),
    UNIQUE (id, source_name, generation)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_documents_generation
    ON knowledge_documents(source_name, generation, external_id);

CREATE TABLE IF NOT EXISTS knowledge_chunks (
    id           BIGSERIAL PRIMARY KEY,
    document_id  BIGINT NOT NULL REFERENCES knowledge_documents(id) ON DELETE CASCADE,
    ordinal      INTEGER NOT NULL CHECK (ordinal >= 0),
    body         TEXT NOT NULL CHECK (octet_length(body) BETWEEN 1 AND 16384),
    UNIQUE (document_id, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_search
    ON knowledge_chunks USING GIN (to_tsvector('simple', body));

CREATE TABLE IF NOT EXISTS knowledge_entities (
    source_name  TEXT NOT NULL,
    generation   UUID NOT NULL,
    kind         TEXT NOT NULL CHECK (length(kind) BETWEEN 1 AND 32),
    entity_key   TEXT NOT NULL CHECK (length(entity_key) BETWEEN 1 AND 256),
    label        TEXT NOT NULL DEFAULT '' CHECK (length(label) <= 512),
    data         JSONB NOT NULL DEFAULT '{}',
    document_id  BIGINT,
    PRIMARY KEY (source_name, generation, kind, entity_key),
    FOREIGN KEY (source_name, generation) REFERENCES knowledge_sync_runs(source_name, generation) ON DELETE CASCADE,
    FOREIGN KEY (document_id, source_name, generation)
        REFERENCES knowledge_documents(id, source_name, generation) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_knowledge_entities_key ON knowledge_entities(kind, entity_key);

CREATE TABLE IF NOT EXISTS knowledge_entity_links (
    source_name  TEXT NOT NULL,
    generation   UUID NOT NULL,
    document_id  BIGINT NOT NULL,
    from_kind    TEXT NOT NULL CHECK (length(from_kind) BETWEEN 1 AND 32),
    from_key     TEXT NOT NULL CHECK (length(from_key) BETWEEN 1 AND 256),
    relation     TEXT NOT NULL CHECK (length(relation) BETWEEN 1 AND 64),
    to_kind      TEXT NOT NULL CHECK (length(to_kind) BETWEEN 1 AND 32),
    to_key       TEXT NOT NULL CHECK (length(to_key) BETWEEN 1 AND 256),
    PRIMARY KEY (source_name, generation, from_kind, from_key, relation, to_kind, to_key),
    FOREIGN KEY (source_name, generation) REFERENCES knowledge_sync_runs(source_name, generation) ON DELETE CASCADE,
    FOREIGN KEY (document_id, source_name, generation)
        REFERENCES knowledge_documents(id, source_name, generation) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_knowledge_links_target
    ON knowledge_entity_links(source_name, generation, to_kind, to_key);

CREATE TABLE IF NOT EXISTS knowledge_entity_enrichments (
    source_name     TEXT NOT NULL REFERENCES knowledge_sources(name) ON DELETE CASCADE,
    generation      UUID NOT NULL,
    entity_kind     TEXT NOT NULL CHECK (length(entity_kind) BETWEEN 1 AND 32),
    entity_key      TEXT NOT NULL CHECK (length(entity_key) BETWEEN 1 AND 256),
    enrichment_kind TEXT NOT NULL CHECK (length(enrichment_kind) BETWEEN 1 AND 64),
    data            JSONB NOT NULL CHECK (octet_length(data::text) <= 65536),
    observed_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_name, generation, entity_kind, entity_key, enrichment_kind),
    FOREIGN KEY (source_name, generation) REFERENCES knowledge_sync_runs(source_name, generation) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_knowledge_enrichments_entity
    ON knowledge_entity_enrichments(entity_kind, entity_key);
