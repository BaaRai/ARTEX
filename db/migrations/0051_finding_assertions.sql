-- Structured, machine-checked proof assertions for findings (A1).
--
-- These are evaluated against immutable bound traffic snapshots. They are the
-- machine verdict input, deliberately separate from poe_level/evidence_quotes
-- (agent narrative) and from findings.status (operator disposition).
--
-- Roles gate verification: baseline (negative control), proof (positive), and
-- verification (independent reproduction) must all have at least one passing
-- assertion before a finding can be marked verified.

CREATE TABLE IF NOT EXISTS finding_assertions (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('baseline','control','proof','verification','supporting')),
    kind TEXT NOT NULL CHECK (kind IN (
        'http_status','header_match','body_regex','body_quote','not_match',
        'diff_identity_assert','json_path','cors_headers','dnslog_hit'
    )),
    traffic_id TEXT,
    spec JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(spec) = 'object'),
    result TEXT NOT NULL DEFAULT 'pending' CHECK (result IN ('pending','pass','fail','error')),
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    evaluated_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS finding_assertions_finding_role ON finding_assertions(finding_id, role);

-- Callback receipts recorded by the dnslog tool's poll action. Stored at poll
-- time so later verification runs stay deterministic and offline: re-evaluating
-- a finding must never depend on a live Interactsh session or on LLM prose.
CREATE TABLE IF NOT EXISTS dnslog_hits (
    id BIGSERIAL PRIMARY KEY,
    owner TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    unique_id TEXT NOT NULL,
    protocol TEXT NOT NULL DEFAULT '',
    observed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (correlation_id, unique_id)
);
CREATE INDEX IF NOT EXISTS dnslog_hits_lookup ON dnslog_hits(correlation_id, owner);
