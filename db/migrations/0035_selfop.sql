CREATE TABLE IF NOT EXISTS selfop_versions (
    id           BIGSERIAL PRIMARY KEY,
    version_id   TEXT NOT NULL UNIQUE,
    artifact     TEXT NOT NULL DEFAULT 'skill',
    name         TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL DEFAULT '',
    note         TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_selfop_versions_artifact ON selfop_versions(artifact, created_at DESC);

CREATE TABLE IF NOT EXISTS selfop_instances (
    id          BIGSERIAL PRIMARY KEY,
    instance_id TEXT NOT NULL UNIQUE,
    task_id     TEXT NOT NULL DEFAULT '',
    version_id  TEXT NOT NULL DEFAULT '',
    artifact    TEXT NOT NULL DEFAULT 'skill',
    success     BOOLEAN NOT NULL DEFAULT false,
    score       DOUBLE PRECISION NOT NULL DEFAULT 0,
    failure_kind TEXT NOT NULL DEFAULT '',
    trajectory  TEXT NOT NULL DEFAULT '',
    evaluator   TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_selfop_instances_task ON selfop_instances(task_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_selfop_instances_version ON selfop_instances(version_id, created_at DESC);

CREATE TABLE IF NOT EXISTS selfop_gradients (
    id          BIGSERIAL PRIMARY KEY,
    gradient_id TEXT NOT NULL UNIQUE,
    instance_id TEXT NOT NULL DEFAULT '',
    version_id  TEXT NOT NULL DEFAULT '',
    artifact    TEXT NOT NULL DEFAULT 'skill',
    target      TEXT NOT NULL DEFAULT '',
    direction   TEXT NOT NULL DEFAULT 'add',
    strength    DOUBLE PRECISION NOT NULL DEFAULT 0,
    cluster_key TEXT NOT NULL DEFAULT '',
    evidence    TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_selfop_gradients_cluster ON selfop_gradients(cluster_key, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_selfop_gradients_instance ON selfop_gradients(instance_id, created_at DESC);

CREATE TABLE IF NOT EXISTS selfop_reports (
    id              BIGSERIAL PRIMARY KEY,
    config          JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL DEFAULT 'shadow',
    verdict         TEXT NOT NULL DEFAULT 'clean',
    instances       INTEGER NOT NULL DEFAULT 0,
    versions        INTEGER NOT NULL DEFAULT 0,
    gradients       INTEGER NOT NULL DEFAULT 0,
    candidates      JSONB NOT NULL DEFAULT '[]'::jsonb,
    gradients_ledger JSONB NOT NULL DEFAULT '[]'::jsonb,
    mass_series     JSONB NOT NULL DEFAULT '[]'::jsonb,
    converged       BOOLEAN NOT NULL DEFAULT false,
    stop_at         TEXT NOT NULL DEFAULT '',
    signals         JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_selfop_reports_verdict ON selfop_reports(verdict, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_selfop_reports_status ON selfop_reports(status, created_at DESC);
