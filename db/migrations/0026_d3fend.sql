CREATE TABLE IF NOT EXISTS d3fend_profiles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    asset_id   BIGINT NOT NULL DEFAULT 0,
    name       TEXT NOT NULL DEFAULT '',
    objects    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, asset_id, name)
);
CREATE INDEX IF NOT EXISTS idx_d3fend_profiles_task ON d3fend_profiles(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_d3fend_profiles_asset ON d3fend_profiles(task_id, asset_id);

CREATE TABLE IF NOT EXISTS d3fend_mappings (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id   BIGINT NOT NULL DEFAULT 0,
    object_kind TEXT NOT NULL DEFAULT '',
    object_id   TEXT NOT NULL,
    object_name TEXT NOT NULL DEFAULT '',
    source      TEXT NOT NULL DEFAULT 'manual',
    confidence  DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence    TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'observed',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, entity_type, entity_id, object_id, source)
);
CREATE INDEX IF NOT EXISTS idx_d3fend_mappings_task ON d3fend_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_d3fend_mappings_entity ON d3fend_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_d3fend_mappings_object ON d3fend_mappings(task_id, object_kind, object_id, status);
