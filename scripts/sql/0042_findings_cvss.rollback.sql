-- Rollback for db/migrations/0042_findings_cvss.sql (reverse of each step).
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_confirmed;
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_score;
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_vector;
