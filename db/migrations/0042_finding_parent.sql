-- Parent/derived finding relationship (self-FK). NULL = root finding.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS parent_finding_id BIGINT REFERENCES findings(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_findings_parent ON findings(parent_finding_id) WHERE parent_finding_id IS NOT NULL;
