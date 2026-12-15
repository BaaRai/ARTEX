-- Persistent website knowledge (spec P1): a per-URL knowledge snapshot that
-- complements the exploration/asset graph without changing it. It records the
-- page classification, discovered forms, observed security headers, detected
-- technologies (with confidence), auth requirement, and change history, so
-- analysts retrieve accumulated knowledge instead of re-observing. One row per
-- (task, url); re-observation updates it and bumps change_count.
CREATE TABLE IF NOT EXISTS website_knowledge (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    url           TEXT NOT NULL,
    page_class    TEXT NOT NULL DEFAULT 'unknown',
    requires_auth BOOLEAN NOT NULL DEFAULT false,
    status_code   INTEGER NOT NULL DEFAULT 0,
    forms         JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(forms) = 'array'),
    sec_headers   JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(sec_headers) = 'object'),
    technologies  JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(technologies) = 'array'),
    change_count  BIGINT NOT NULL DEFAULT 0,
    first_seen_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, url)
);
CREATE INDEX IF NOT EXISTS idx_website_knowledge_task ON website_knowledge(task_id, last_seen_at DESC);
