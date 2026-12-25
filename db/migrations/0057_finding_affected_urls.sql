-- Structured list of URLs affected by a finding. Previously affected URLs were
-- only written as free text inside the report, so exports and filters could not
-- use them. The GIN index serves the exact-element affected_url filter.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS affected_urls TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS idx_findings_affected_urls ON findings USING GIN(affected_urls);
