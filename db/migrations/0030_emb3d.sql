CREATE TABLE IF NOT EXISTS emb3d_profiles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    asset_id   BIGINT NOT NULL DEFAULT 0,
    name       TEXT NOT NULL DEFAULT '',
    properties JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, asset_id, name)
);
CREATE INDEX IF NOT EXISTS idx_emb3d_profiles_task ON emb3d_profiles(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_emb3d_profiles_asset ON emb3d_profiles(task_id, asset_id);

CREATE TABLE IF NOT EXISTS emb3d_mappings (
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
CREATE INDEX IF NOT EXISTS idx_emb3d_mappings_task ON emb3d_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_emb3d_mappings_entity ON emb3d_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_emb3d_mappings_object ON emb3d_mappings(task_id, object_kind, object_id, status);
