-- 0029: finding_validations — append-only ledger of deterministic validator
-- verdicts over captured MITM evidence (onda 2.4). The confirmed-gate treats
-- any row with outcome <> 'refuted' (i.e. confirmed OR inconclusive) as a
-- passing validation; only a refuted-only history blocks marking a top-5-class
-- finding confirmed without the operator override.
--
-- rollback:
--   DROP INDEX IF EXISTS idx_finding_validations_finding;
--   DROP TABLE IF EXISTS finding_validations;

CREATE TABLE IF NOT EXISTS finding_validations (
    id         BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    vulnclass  TEXT NOT NULL,
    outcome    TEXT NOT NULL CHECK (outcome IN ('confirmed','refuted','inconclusive')),
    detail     JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_finding_validations_finding ON finding_validations(finding_id, id DESC);
