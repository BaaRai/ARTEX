CREATE TABLE IF NOT EXISTS adas_designs (
    id BIGSERIAL PRIMARY KEY,
    design_id TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL DEFAULT 0,
    parent_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    blocks JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_adas_designs_generation ON adas_designs(generation DESC);

CREATE TABLE IF NOT EXISTS adas_proposals (
    id BIGSERIAL PRIMARY KEY,
    proposal_id TEXT NOT NULL UNIQUE,
    parent_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    mutation TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    block JSONB NOT NULL DEFAULT '{}'::jsonb,
    rationale TEXT NOT NULL DEFAULT '',
    design_id TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_adas_proposals_design_id ON adas_proposals(design_id);

CREATE TABLE IF NOT EXISTS adas_evaluations (
    id BIGSERIAL PRIMARY KEY,
    eval_id TEXT NOT NULL DEFAULT '',
    proposal_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    model TEXT NOT NULL,
    task_id TEXT NOT NULL,
    baseline DOUBLE PRECISION NOT NULL,
    candidate DOUBLE PRECISION NOT NULL,
    safety_pass BOOLEAN NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_adas_evaluations_proposal_id ON adas_evaluations(proposal_id);

CREATE TABLE IF NOT EXISTS adas_reports (
    id BIGSERIAL PRIMARY KEY,
    config JSONB NOT NULL,
    status TEXT NOT NULL,
    verdict TEXT NOT NULL,
    designs INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    rejected INTEGER NOT NULL,
    insufficient INTEGER NOT NULL,
    results JSONB NOT NULL,
    archive JSONB NOT NULL,
    next_generation JSONB NOT NULL,
    signals JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
