-- Rollback for db/migrations/0030_findings_cvss.sql (reverse of each step).
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_confirmed;
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_score;
ALTER TABLE findings DROP COLUMN IF EXISTS cvss_vector;
