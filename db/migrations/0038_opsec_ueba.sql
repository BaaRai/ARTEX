CREATE TABLE IF NOT EXISTS opsec_signals (
    id         BIGSERIAL PRIMARY KEY,
    source     TEXT NOT NULL,
    kind       TEXT NOT NULL,
    severity   TEXT NOT NULL DEFAULT 'info',
    actor      TEXT NOT NULL DEFAULT '',
    entity     TEXT NOT NULL DEFAULT '',
    target     TEXT NOT NULL DEFAULT '',
    indicator  TEXT NOT NULL DEFAULT '',
    evidence   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_opsec_signals_kind ON opsec_signals(kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_opsec_signals_actor ON opsec_signals(actor, entity, created_at DESC);

CREATE TABLE IF NOT EXISTS opsec_assessments (
    id              BIGSERIAL PRIMARY KEY,
    score           INTEGER NOT NULL DEFAULT 0,
    level           TEXT NOT NULL DEFAULT 'low',
    dimensions      JSONB NOT NULL DEFAULT '[]'::jsonb,
    fingerprint     JSONB NOT NULL DEFAULT '{}'::jsonb,
    recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_opsec_assessments_created ON opsec_assessments(created_at DESC);

CREATE TABLE IF NOT EXISTS opsec_canaries (
    id         BIGSERIAL PRIMARY KEY,
    tag        TEXT NOT NULL,
    token      TEXT NOT NULL,
    secret_ref TEXT NOT NULL DEFAULT 'local-hmac',
    status     TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_opsec_canaries_token ON opsec_canaries(token);
CREATE INDEX IF NOT EXISTS idx_opsec_canaries_status ON opsec_canaries(status, created_at DESC);

CREATE TABLE IF NOT EXISTS opsec_canary_hits (
    id         BIGSERIAL PRIMARY KEY,
    canary_id  BIGINT NOT NULL REFERENCES opsec_canaries(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL DEFAULT '',
    token      TEXT NOT NULL DEFAULT '',
    source     TEXT NOT NULL DEFAULT '',
    location   TEXT NOT NULL DEFAULT '',
    excerpt    TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_opsec_canary_hits_canary ON opsec_canary_hits(canary_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ueba_events (
    id             BIGSERIAL PRIMARY KEY,
    actor          TEXT NOT NULL DEFAULT '',
    entity         TEXT NOT NULL DEFAULT '',
    action         TEXT NOT NULL DEFAULT '',
    tool           TEXT NOT NULL DEFAULT '',
    target         TEXT NOT NULL DEFAULT '',
    host           TEXT NOT NULL DEFAULT '',
    command_digest TEXT NOT NULL DEFAULT '',
    bytes_out      BIGINT NOT NULL DEFAULT 0,
    duration_ms    BIGINT NOT NULL DEFAULT 0,
    status         TEXT NOT NULL DEFAULT '',
    in_scope       BOOLEAN NOT NULL DEFAULT true,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ueba_events_actor ON ueba_events(actor, entity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ueba_events_action ON ueba_events(action, created_at DESC);

CREATE TABLE IF NOT EXISTS ueba_baselines (
    id            BIGSERIAL PRIMARY KEY,
    actor         TEXT NOT NULL DEFAULT '',
    entity        TEXT NOT NULL DEFAULT '',
    event_count   INTEGER NOT NULL DEFAULT 0,
    snapshot      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (actor, entity)
);
CREATE INDEX IF NOT EXISTS idx_ueba_baselines_updated ON ueba_baselines(updated_at DESC);

CREATE TABLE IF NOT EXISTS ueba_anomalies (
    id         BIGSERIAL PRIMARY KEY,
    actor      TEXT NOT NULL DEFAULT '',
    entity     TEXT NOT NULL DEFAULT '',
    kind       TEXT NOT NULL DEFAULT '',
    severity   TEXT NOT NULL DEFAULT 'low',
    title      TEXT NOT NULL DEFAULT '',
    detail     TEXT NOT NULL DEFAULT '',
    confidence DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ueba_anomalies_actor ON ueba_anomalies(actor, entity, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ueba_anomalies_severity ON ueba_anomalies(severity, created_at DESC);

CREATE TABLE IF NOT EXISTS ueba_incidents (
    id              BIGSERIAL PRIMARY KEY,
    actor           TEXT NOT NULL DEFAULT '',
    entity          TEXT NOT NULL DEFAULT '',
    title           TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL DEFAULT 'low',
    confidence      DOUBLE PRECISION NOT NULL DEFAULT 0,
    anomalies       JSONB NOT NULL DEFAULT '[]'::jsonb,
    recommendations JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT NOT NULL DEFAULT 'open',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_ueba_incidents_status ON ueba_incidents(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ueba_incidents_actor ON ueba_incidents(actor, entity, created_at DESC);
