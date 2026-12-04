-- 0030: findings CVSS v3.1 columns (onda 5.1). Additive scoring metadata for
-- VDP-grade reports: the ordinal severity column stays authoritative for
-- ordering and filters; cvss_score is the FIRST-computed base score and
-- cvss_confirmed marks operator ratification (last-write-wins via the PATCH
-- route). Empty vector / NULL score = not scored yet.
--
-- rollback:
--   ALTER TABLE findings DROP COLUMN IF EXISTS cvss_confirmed;
--   ALTER TABLE findings DROP COLUMN IF EXISTS cvss_score;
--   ALTER TABLE findings DROP COLUMN IF EXISTS cvss_vector;

ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_vector TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_score NUMERIC(3,1);
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss_confirmed BOOLEAN NOT NULL DEFAULT false;
