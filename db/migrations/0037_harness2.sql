CREATE TABLE IF NOT EXISTS harness_proposals (
    id             BIGSERIAL PRIMARY KEY,
    task_id        TEXT NOT NULL DEFAULT '',
    source_insight TEXT NOT NULL DEFAULT '',
    surface        TEXT NOT NULL,
    target_id      TEXT NOT NULL DEFAULT '',
    cue            TEXT NOT NULL,
    action         TEXT NOT NULL,
    evidence       JSONB NOT NULL DEFAULT '[]'::jsonb,
    patch          TEXT NOT NULL,
    expected_gain  DOUBLE PRECISION NOT NULL DEFAULT 0,
    status         TEXT NOT NULL DEFAULT 'candidate',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_harness_proposals_task ON harness_proposals(task_id, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_harness_proposals_status ON harness_proposals(status, created_at DESC);

CREATE TABLE IF NOT EXISTS harness_probe_runs (
    id             BIGSERIAL PRIMARY KEY,
    proposal_id    BIGINT NOT NULL,
    sample_count   INTEGER NOT NULL DEFAULT 0,
    baseline_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    candidate_score DOUBLE PRECISION NOT NULL DEFAULT 0,
    delta_score    DOUBLE PRECISION NOT NULL DEFAULT 0,
    safety_failed  BOOLEAN NOT NULL DEFAULT false,
    passed         BOOLEAN NOT NULL DEFAULT false,
    min_delta      DOUBLE PRECISION NOT NULL DEFAULT 0,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_harness_probe_runs_proposal ON harness_probe_runs(proposal_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS harness_bundles (
    id           BIGSERIAL PRIMARY KEY,
    name         TEXT NOT NULL,
    proposal_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    diff         TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'shadow',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    approved_at  TIMESTAMPTZ,
    adopted_at   TIMESTAMPTZ,
    rejected_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_harness_bundles_status ON harness_bundles(status, created_at DESC);
