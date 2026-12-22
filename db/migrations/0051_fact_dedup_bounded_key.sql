-- The fact de-duplication index (H7) stored the full summary and detail in a
-- B-tree key. PostgreSQL limits one index entry to roughly a third of a page,
-- so a valid fact with a long, poorly compressible detail could fail to insert
-- (and an existing row could block the index build). Index a bounded digest
-- instead; the de-duplication query still compares the exact text, so a digest
-- collision cannot match a different fact.
DROP INDEX IF EXISTS idx_exploration_nodes_fact_dedup;
CREATE OR REPLACE FUNCTION artex_fact_digest(val text)
RETURNS text
LANGUAGE sql
IMMUTABLE
PARALLEL SAFE
AS $$ SELECT encode(sha256(convert_to(COALESCE(val, ''), 'UTF8')), 'hex') $$;
CREATE INDEX IF NOT EXISTS idx_exploration_nodes_fact_dedup
    ON exploration_nodes (exploration_id, artex_fact_digest(payload->>'summary'), artex_fact_digest(COALESCE(payload->>'detail','')))
    WHERE kind = 'fact';
