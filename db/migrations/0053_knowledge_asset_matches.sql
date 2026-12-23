CREATE TABLE IF NOT EXISTS knowledge_asset_matches (
    asset_id       BIGINT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    document_id    BIGINT NOT NULL,
    source_name    TEXT NOT NULL,
    generation     UUID NOT NULL,
    match_kind     TEXT NOT NULL CHECK (match_kind IN ('product_version')),
    matched_value  TEXT NOT NULL CHECK (length(matched_value) BETWEEN 1 AND 512),
    confidence     REAL NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
    status         TEXT NOT NULL DEFAULT 'suggested' CHECK (status IN ('suggested','dismissed','confirmed')),
    observed_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY(asset_id,document_id,match_kind,matched_value),
    FOREIGN KEY (source_name,generation) REFERENCES knowledge_sync_runs(source_name,generation) ON DELETE CASCADE,
    FOREIGN KEY (document_id,source_name,generation)
        REFERENCES knowledge_documents(id,source_name,generation) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_knowledge_asset_matches_asset ON knowledge_asset_matches(asset_id,status,confidence DESC);
