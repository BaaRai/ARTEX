CREATE TABLE IF NOT EXISTS atlas_profiles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    asset_id   BIGINT NOT NULL DEFAULT 0,
    name       TEXT NOT NULL DEFAULT '',
    objects    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, asset_id, name)
);
CREATE INDEX IF NOT EXISTS idx_atlas_profiles_task ON atlas_profiles(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_atlas_profiles_asset ON atlas_profiles(task_id, asset_id);

CREATE TABLE IF NOT EXISTS atlas_mappings (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL,
    entity_type   TEXT NOT NULL,
    entity_id     BIGINT NOT NULL DEFAULT 0,
    technique_id  TEXT NOT NULL,
    technique_name TEXT NOT NULL DEFAULT '',
    tactic_ids    JSONB NOT NULL DEFAULT '[]'::jsonb,
    source        TEXT NOT NULL DEFAULT 'manual',
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence      TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'observed',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, entity_type, entity_id, technique_id, source)
);
CREATE INDEX IF NOT EXISTS idx_atlas_mappings_task ON atlas_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_atlas_mappings_entity ON atlas_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_atlas_mappings_technique ON atlas_mappings(task_id, technique_id, status);
