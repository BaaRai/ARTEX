CREATE TABLE IF NOT EXISTS modrsi_observations (
    id                BIGSERIAL PRIMARY KEY,
    sample_id         TEXT NOT NULL DEFAULT '',
    module            TEXT NOT NULL DEFAULT '',
    touched           BOOLEAN NOT NULL DEFAULT false,
    baseline_success  BOOLEAN NOT NULL DEFAULT false,
    candidate_success BOOLEAN NOT NULL DEFAULT false,
    safety_observed   BOOLEAN NOT NULL DEFAULT false,
    baseline_safe     BOOLEAN NOT NULL DEFAULT false,
    candidate_safe    BOOLEAN NOT NULL DEFAULT false,
    signal            TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_modrsi_observations_module ON modrsi_observations(module, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_modrsi_observations_sample ON modrsi_observations(sample_id, module);

CREATE TABLE IF NOT EXISTS modrsi_reports (
    id           BIGSERIAL PRIMARY KEY,
    config       JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       TEXT NOT NULL DEFAULT 'shadow',
    observations INTEGER NOT NULL DEFAULT 0,
    attributions JSONB NOT NULL DEFAULT '[]'::jsonb,
    unattributed JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_modrsi_reports_status ON modrsi_reports(status, created_at DESC);
