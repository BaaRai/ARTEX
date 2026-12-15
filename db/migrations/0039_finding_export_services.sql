CREATE TABLE IF NOT EXISTS finding_export_services (
    id BIGSERIAL PRIMARY KEY,
    name TEXT NOT NULL,
    config JSONB NOT NULL DEFAULT '{}'
);
