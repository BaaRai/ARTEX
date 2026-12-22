-- Exact identifiers are compared case-insensitively by the retrieval path.
-- Functional indexes keep those lookups indexed on large local corpora.
CREATE INDEX IF NOT EXISTS idx_knowledge_entities_key_lower
    ON knowledge_entities(lower(entity_key));
CREATE INDEX IF NOT EXISTS idx_knowledge_enrichments_key_lower
    ON knowledge_entity_enrichments(lower(entity_key));
