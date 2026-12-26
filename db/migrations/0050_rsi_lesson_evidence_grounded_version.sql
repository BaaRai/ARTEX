-- Ties a lesson's finding-evidence to the finding's evidence_version at grounding
-- time, so staleness re-grounding (db/lessons.go) can tell when the ground a
-- lesson rests on has moved. Additive and idempotent. Backfilled to each
-- finding's current evidence_version so existing lessons are not treated as
-- drifted on deploy: drift accrues only from evidence bumps after this migration.
ALTER TABLE rsi_lesson_evidence
    ADD COLUMN IF NOT EXISTS grounded_evidence_version BIGINT NOT NULL DEFAULT 0;

UPDATE rsi_lesson_evidence e
SET grounded_evidence_version = f.evidence_version
FROM findings f
WHERE e.source_kind = 'finding'
  AND e.source_id = f.id
  AND e.grounded_evidence_version = 0
  AND f.evidence_version <> 0;
