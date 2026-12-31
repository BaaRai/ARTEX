-- A finding may cite the public CVE record it is based on.
--
-- cve_advisories is keyed by (cve_id, source) and carries each feed's own CVSS
-- base score. When a worker reports a finding with both a CVE id and a CVSS
-- vector, the vector's derived score is compared against that record in the
-- same transaction and any disagreement is stored in cvss_mismatch.
--
-- The note never blocks or rewrites the finding: the supplied vector stays what
-- the finding is scored by, and the note is what the worker and the operator
-- read. An empty cvss_mismatch means either no citation, no vector, no advisory
-- row for that id yet, or agreement within tolerance.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cve_id TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_mismatch TEXT NOT NULL DEFAULT '';

CREATE INDEX IF NOT EXISTS findings_cve_id_idx ON findings (cve_id) WHERE cve_id IS NOT NULL;