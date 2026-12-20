-- Finding review provenance (spec P1): who promoted a finding to "verified" and
-- when, so the independent-reviewer gate is auditable. Additive; existing
-- findings keep NULL (never reviewer-promoted). The verification_status column
-- is unchanged and now also accepts the richer 8-state vocabulary (validated in
-- Go, not by a CHECK constraint, consistent with the existing design).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verified_by TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ;
