CREATE TABLE IF NOT EXISTS engage_profiles (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL,
    asset_id   BIGINT NOT NULL DEFAULT 0,
    name       TEXT NOT NULL DEFAULT '',
    objects    JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, asset_id, name)
);
CREATE INDEX IF NOT EXISTS idx_engage_profiles_task ON engage_profiles(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_engage_profiles_asset ON engage_profiles(task_id, asset_id);

CREATE TABLE IF NOT EXISTS engage_mappings (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL,
    entity_type   TEXT NOT NULL,
    entity_id     BIGINT NOT NULL DEFAULT 0,
    activity_id   TEXT NOT NULL,
    activity_name TEXT NOT NULL DEFAULT '',
    goal_ids      JSONB NOT NULL DEFAULT '[]'::jsonb,
    approach_ids  JSONB NOT NULL DEFAULT '[]'::jsonb,
    source        TEXT NOT NULL DEFAULT 'manual',
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence      TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'observed',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE(task_id, entity_type, entity_id, activity_id, source)
);
CREATE INDEX IF NOT EXISTS idx_engage_mappings_task ON engage_mappings(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_engage_mappings_entity ON engage_mappings(task_id, entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_engage_mappings_activity ON engage_mappings(task_id, activity_id, status);
