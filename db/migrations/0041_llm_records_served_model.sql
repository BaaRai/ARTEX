-- Onda 21 D2 (price-by-served): llm_records gains the wire model that
-- actually answered, captured from the raw SSE frames ("model":"...").
-- Rows whose frames carry no parsable model default to the REQUESTED model —
-- the same rule llmrec applies to llm_usage.served_model (onda 7).
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS served_model TEXT;

UPDATE llm_records
SET served_model = COALESCE(substring(raw_response::text from '"model"\s*:\s*"([^"]+)"'), model)
WHERE served_model IS NULL;
