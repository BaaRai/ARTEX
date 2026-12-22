-- One canonical entity can be referenced by many source documents. Keep the
-- normalized entity row, and record every document that asserted the relation.
CREATE TABLE IF NOT EXISTS knowledge_entity_documents (
    source_name TEXT NOT NULL,
    generation UUID NOT NULL,
    kind TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    document_id BIGINT NOT NULL,
    PRIMARY KEY (source_name, generation, kind, entity_key, document_id),
    FOREIGN KEY (source_name, generation, kind, entity_key)
        REFERENCES knowledge_entities(source_name, generation, kind, entity_key) ON DELETE CASCADE,
    FOREIGN KEY (document_id, source_name, generation)
        REFERENCES knowledge_documents(id, source_name, generation) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_knowledge_entity_documents_document
    ON knowledge_entity_documents(document_id, kind, entity_key);
INSERT INTO knowledge_entity_documents(source_name, generation, kind, entity_key, document_id)
SELECT source_name, generation, kind, entity_key, document_id
FROM knowledge_entities WHERE document_id IS NOT NULL
ON CONFLICT DO NOTHING;
