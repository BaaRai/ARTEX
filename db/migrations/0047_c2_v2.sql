-- C2 v2: job kinds (exec/get_file/put_file/sleep/die), listener manager,
-- per-implant malleable profile (jitter, user-agent) and expiry, file
-- transfer storage, and web shell integrity verification timestamps.

ALTER TABLE c2_implants ADD COLUMN IF NOT EXISTS jitter_seconds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE c2_implants ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';
ALTER TABLE c2_implants ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE c2_implants ADD COLUMN IF NOT EXISTS fallback_url TEXT NOT NULL DEFAULT '';
-- status gains 'dead': an implant told to die (or past its expiry).
ALTER TABLE c2_implants DROP CONSTRAINT IF EXISTS c2_implants_status_chk;
ALTER TABLE c2_implants ADD CONSTRAINT c2_implants_status_chk CHECK (status IN ('built','online','stale','dead'));

ALTER TABLE c2_jobs ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'exec'
    CHECK (kind IN ('exec','get_file','put_file','sleep','die','relay_add','relay_del'));
ALTER TABLE c2_jobs ADD COLUMN IF NOT EXISTS path TEXT NOT NULL DEFAULT '';
-- data: base64 payload of a put_file job (never the raw bytes).
ALTER TABLE c2_jobs ADD COLUMN IF NOT EXISTS data TEXT NOT NULL DEFAULT '';

-- Listener manager: one row per HTTP(S) beacon listener the server runs.
-- cert_pem/key_pem hold the generated self-signed pair when tls is on.
CREATE TABLE IF NOT EXISTS c2_listeners (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL DEFAULT '',
    bind        TEXT NOT NULL DEFAULT '0.0.0.0',
    port        INTEGER NOT NULL,
    tls         BOOLEAN NOT NULL DEFAULT false,
    cert_pem    TEXT NOT NULL DEFAULT '',
    key_pem     TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'stopped' CHECK (status IN ('stopped','running','error')),
    error       TEXT NOT NULL DEFAULT '',
    checkins    BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
DROP TRIGGER IF EXISTS trg_c2_listeners_upd ON c2_listeners;
CREATE TRIGGER trg_c2_listeners_upd BEFORE UPDATE ON c2_listeners
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

-- File transfer between the panel and an implant: direction 'in' = fetched
-- from the target (content base64), 'out' = pushed to the target.
CREATE TABLE IF NOT EXISTS c2_files (
    id          BIGSERIAL PRIMARY KEY,
    implant_id  BIGINT NOT NULL REFERENCES c2_implants(id) ON DELETE CASCADE,
    direction   TEXT NOT NULL DEFAULT 'in' CHECK (direction IN ('in','out')),
    path        TEXT NOT NULL DEFAULT '',
    sha256      TEXT NOT NULL DEFAULT '',
    bytes       BIGINT NOT NULL DEFAULT 0,
    content     TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_c2_files_implant ON c2_files(implant_id, id DESC);

-- Web shell integrity: the panel can re-read the shell file off the target
-- and compare hashes; last_verified_at records the latest check.
ALTER TABLE web_shells ADD COLUMN IF NOT EXISTS last_verified_at TIMESTAMPTZ;
ALTER TABLE web_shells ADD COLUMN IF NOT EXISTS last_verify_ok BOOLEAN;

-- P2P relay: a row per parent -> child link the parent forwards beacons for.
-- parent_id/child_id are beacon ids (c2_implants.implant_id).
CREATE TABLE IF NOT EXISTS c2_relays (
    id          BIGSERIAL PRIMARY KEY,
    parent_id   TEXT NOT NULL,
    child_id    TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (parent_id, child_id)
);
