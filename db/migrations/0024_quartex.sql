-- QUARTEX (Quantum AI) migration: provider profiles, active-provider uniqueness
-- and the auditable QAI job ledger. Fresh installs get the same DDL from
-- schema.sql; this migration upgrades databases that already ran 0014.
CREATE TABLE IF NOT EXISTS qai_providers (
    id            BIGSERIAL PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    vendor        TEXT NOT NULL,
    base_url      TEXT NOT NULL DEFAULT '',
    api_key       TEXT,
    api_key_hint  TEXT NOT NULL DEFAULT '',
    region        TEXT NOT NULL DEFAULT '',
    project       TEXT NOT NULL DEFAULT '',
    backend       TEXT NOT NULL DEFAULT '',
    model         TEXT NOT NULL DEFAULT '',
    proxy         TEXT NOT NULL DEFAULT '',
    options       JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    priority      INTEGER NOT NULL DEFAULT 0,
    active        BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_qai_one_active ON qai_providers(active) WHERE active;
DROP TRIGGER IF EXISTS trg_qai_providers_upd ON qai_providers;
CREATE TRIGGER trg_qai_providers_upd BEFORE UPDATE ON qai_providers
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS qai_jobs (
    id           BIGSERIAL PRIMARY KEY,
    provider_id  BIGINT REFERENCES qai_providers(id) ON DELETE SET NULL,
    vendor       TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('circuit','qubo','inference','qrng','sample')),
    external_id  TEXT NOT NULL DEFAULT '',
    state        TEXT NOT NULL CHECK (state IN ('queued','running','completed','failed','canceled')),
    request      JSONB NOT NULL DEFAULT '{}'::jsonb,
    result       JSONB NOT NULL DEFAULT '{}'::jsonb,
    error        TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_qai_jobs_recent ON qai_jobs(created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_qai_jobs_provider ON qai_jobs(provider_id, id);
DROP TRIGGER IF EXISTS trg_qai_jobs_upd ON qai_jobs;
CREATE TRIGGER trg_qai_jobs_upd BEFORE UPDATE ON qai_jobs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
