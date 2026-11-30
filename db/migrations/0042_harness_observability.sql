CREATE TABLE IF NOT EXISTS harnessobs_edits (
    id          BIGSERIAL PRIMARY KEY,
    edit_id     TEXT NOT NULL UNIQUE,
    proposal_id BIGINT NOT NULL DEFAULT 0,
    module      TEXT NOT NULL DEFAULT '',
    surface     TEXT NOT NULL DEFAULT '',
    summary     TEXT NOT NULL DEFAULT '',
    prediction  JSONB NOT NULL DEFAULT '{}'::jsonb,
    status      TEXT NOT NULL DEFAULT 'proposed',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    verified_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_harnessobs_edits_status ON harnessobs_edits(status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_harnessobs_edits_proposal ON harnessobs_edits(proposal_id, created_at DESC);

CREATE TABLE IF NOT EXISTS harnessobs_observations (
    id          BIGSERIAL PRIMARY KEY,
    edit_id     TEXT NOT NULL DEFAULT '',
    metric      TEXT NOT NULL DEFAULT '',
    value       DOUBLE PRECISION NOT NULL DEFAULT 0,
    samples     INTEGER NOT NULL DEFAULT 0,
    safety_pass BOOLEAN NOT NULL DEFAULT false,
    notes       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_harnessobs_observations_edit ON harnessobs_observations(edit_id, created_at DESC);

CREATE TABLE IF NOT EXISTS harnessobs_reports (
    id                  BIGSERIAL PRIMARY KEY,
    config              JSONB NOT NULL DEFAULT '{}'::jsonb,
    status              TEXT NOT NULL DEFAULT 'shadow',
    verdict             TEXT NOT NULL DEFAULT 'clean',
    edits               INTEGER NOT NULL DEFAULT 0,
    verified            INTEGER NOT NULL DEFAULT 0,
    falsified           INTEGER NOT NULL DEFAULT 0,
    pending             INTEGER NOT NULL DEFAULT 0,
    calibration         DOUBLE PRECISION NOT NULL DEFAULT 0,
    falsification_rate  DOUBLE PRECISION NOT NULL DEFAULT 0,
    verifications       JSONB NOT NULL DEFAULT '[]'::jsonb,
    signals             JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_harnessobs_reports_verdict ON harnessobs_reports(verdict, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_harnessobs_reports_status ON harnessobs_reports(status, created_at DESC);
