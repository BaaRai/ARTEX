-- Customer-tier Compendium corpora marked available to every customer. A source
-- listed here is visible to all companies' tasks (like a base corpus), on top of
-- any per-company assignment in company_compendium. Base-tier corpora are always
-- global and are not stored here.
CREATE TABLE IF NOT EXISTS compendium_global (
    source_id  TEXT        PRIMARY KEY,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
