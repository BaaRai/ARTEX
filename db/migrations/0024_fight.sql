CREATE TABLE IF NOT EXISTS fight_profiles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    asset_id   BIGINT NOT NULL DEFAULT 0,
    name       TEXT NOT NULL DEFAULT '',
    objects    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, asset_id, name)
);
CREATE INDEX IF NOT EXISTS idx_fight_profiles_task ON fight_profiles(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_fight_profiles_asset ON fight_profiles(task_id, asset_id);

CREATE TABLE IF NOT EXISTS fight_mappings (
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
CREATE INDEX IF NOT EXISTS idx_fight_mappings_task ON fight_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_fight_mappings_entity ON fight_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_fight_mappings_technique ON fight_mappings(task_id, technique_id, status);
