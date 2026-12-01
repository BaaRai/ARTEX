CREATE TABLE IF NOT EXISTS capec_mappings (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL,
    entity_type   TEXT NOT NULL,
    entity_id     BIGINT NOT NULL DEFAULT 0,
    pattern_id    TEXT NOT NULL,
    pattern_name  TEXT NOT NULL DEFAULT '',
    weaknesses    JSONB NOT NULL DEFAULT '[]'::jsonb,
    taxonomy      JSONB NOT NULL DEFAULT '[]'::jsonb,
    source        TEXT NOT NULL DEFAULT 'manual',
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence      TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'observed',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, entity_type, entity_id, pattern_id, source)
);
CREATE INDEX IF NOT EXISTS idx_capec_mappings_task ON capec_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_capec_mappings_entity ON capec_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_capec_mappings_pattern ON capec_mappings(task_id, pattern_id, status);
