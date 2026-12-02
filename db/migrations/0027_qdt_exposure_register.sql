-- Paper 2605.16549: enrich QDT entries with the evidence-based exposure
-- register fields (confidence, owner, third-party flag, exposure status,
-- priority score and migration wave).
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS exposure_status TEXT NOT NULL DEFAULT 'no';
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS evidence_confidence TEXT NOT NULL DEFAULT 'low';
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS criticality TEXT NOT NULL DEFAULT 'medium';
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS owner TEXT NOT NULL DEFAULT 'unassigned';
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS third_party BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS priority_score DOUBLE PRECISION NOT NULL DEFAULT 0;
ALTER TABLE qrt_qdt_entries ADD COLUMN IF NOT EXISTS migration_wave INTEGER NOT NULL DEFAULT 4;
CREATE INDEX IF NOT EXISTS idx_qrt_qdt_entries_wave ON qrt_qdt_entries(qdt_run_id, migration_wave, priority_score DESC);
