-- Optional MITRE CWE id on findings (#2085). report_finding may carry the
-- CWE id its knowledge_lookup cited; it is stored verbatim (no CHECK, same
-- as status and cvss_vector) and read through knowledge.CanonicalCWE, so an
-- id outside the embedded pack, or a free-text vulnclass, stays unmapped.
-- NULL = never given; such findings behave exactly as before.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cwe TEXT;