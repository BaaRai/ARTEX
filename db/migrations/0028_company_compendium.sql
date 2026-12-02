-- Per-company Compendium scope: which customer-tier corpora are enabled for a
-- company. Base-tier corpora are available to every company and are not stored
-- here; a customer-tier corpus is visible to a company only when it has a row
-- here with enabled = true (tiered default: off until assigned).
CREATE TABLE IF NOT EXISTS company_compendium (
    company_id BIGINT      NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    source_id  TEXT        NOT NULL,
    enabled    BOOLEAN     NOT NULL DEFAULT true,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (company_id, source_id)
);

CREATE INDEX IF NOT EXISTS idx_company_compendium_company ON company_compendium(company_id);
