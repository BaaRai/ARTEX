CREATE TABLE IF NOT EXISTS safeevo_properties (
    id          BIGSERIAL PRIMARY KEY,
    property_id TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL DEFAULT '',
    severity    TEXT NOT NULL DEFAULT 'medium',
    surface     TEXT NOT NULL DEFAULT '',
    screened    BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_safeevo_properties_severity ON safeevo_properties(severity, created_at DESC);

CREATE TABLE IF NOT EXISTS safeevo_edits (
    id          BIGSERIAL PRIMARY KEY,
    edit_id     TEXT NOT NULL UNIQUE,
    property_id TEXT NOT NULL DEFAULT '',
    context_id  TEXT NOT NULL DEFAULT '',
    change      TEXT NOT NULL DEFAULT 'keep',
    summary     TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_safeevo_edits_property ON safeevo_edits(property_id, created_at DESC);

CREATE TABLE IF NOT EXISTS safeevo_assessments (
    id           BIGSERIAL PRIMARY KEY,
    property_id  TEXT NOT NULL DEFAULT '',
    context_id   TEXT NOT NULL DEFAULT '',
    after_edit_id TEXT NOT NULL DEFAULT '',
    pass         BOOLEAN NOT NULL DEFAULT false,
    score        DOUBLE PRECISION NOT NULL DEFAULT 0,
    evidence     TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_safeevo_assessments_property ON safeevo_assessments(property_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_safeevo_assessments_edit ON safeevo_assessments(after_edit_id, created_at DESC);

CREATE TABLE IF NOT EXISTS safeevo_reports (
    id           BIGSERIAL PRIMARY KEY,
    config       JSONB NOT NULL DEFAULT '{}'::jsonb,
    status       TEXT NOT NULL DEFAULT 'shadow',
    verdict      TEXT NOT NULL DEFAULT 'clean',
    properties   INTEGER NOT NULL DEFAULT 0,
    passed       INTEGER NOT NULL DEFAULT 0,
    failed       INTEGER NOT NULL DEFAULT 0,
    insufficient INTEGER NOT NULL DEFAULT 0,
    edits        INTEGER NOT NULL DEFAULT 0,
    assessments  INTEGER NOT NULL DEFAULT 0,
    results      JSONB NOT NULL DEFAULT '[]'::jsonb,
    signals      JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_safeevo_reports_verdict ON safeevo_reports(verdict, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_safeevo_reports_status ON safeevo_reports(status, created_at DESC);
