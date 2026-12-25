-- Finding archive (soft delete): archived findings keep their evidence, report
-- and exploration node, and are hidden from the default findings list, export
-- and stats. archived_at IS NULL means active.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS archived_at TIMESTAMPTZ;
