-- Ownership of agent-built Compendium corpora. A corpus an agent builds during a
-- task is owned by that task's customer (company) and is locked to it: it is only
-- ever visible to the owning company's tasks, cannot be made available to all, and
-- cannot be assigned to another company.
CREATE TABLE IF NOT EXISTS compendium_owner (
    source_id  TEXT        PRIMARY KEY,
    company_id BIGINT      NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_compendium_owner_company ON compendium_owner(company_id);
