-- claim_generation is the identity of an intent's claim: every claim and every
-- operator rerun bumps it, and db.SettleIntentUnclaimed fences a completed run's
-- settle on the generation its own claim bumped. Adds the column and the BEFORE
-- UPDATE trigger that owns the bump, mirroring db/schema.sql (the idempotent base
-- run on every startup). The trigger advances the generation for any write that
-- gives the row a fresh unclaim_token (a claim) or returns a blocked/exhausted/
-- stopped intent to 'open' (a rerun), and never for heartbeats, settlements, or
-- the expiry sweep. Owning the bump at the database boundary keeps the identity
-- guarantee for writers that predate this column — an old panel during a rolling
-- upgrade or rollback writes a fresh token or reopens a stopped intent without
-- touching claim_generation, and the trigger still advances it. Forward-only (no
-- down migration; see docs/OPS.md): an older binary refuses to start against a
-- database that has this migration, so roll back by restoring a pre-upgrade dump.
ALTER TABLE exploration_nodes ADD COLUMN IF NOT EXISTS claim_generation BIGINT NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION bump_claim_generation() RETURNS trigger AS $$
BEGIN
    IF NEW.unclaim_token IS NOT NULL AND OLD.unclaim_token IS DISTINCT FROM NEW.unclaim_token THEN
        NEW.claim_generation := OLD.claim_generation + 1;
    ELSIF OLD.state IN ('blocked','exhausted','stopped') AND NEW.state = 'open' THEN
        NEW.claim_generation := OLD.claim_generation + 1;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_expnodes_claim_generation ON exploration_nodes;
CREATE TRIGGER trg_expnodes_claim_generation BEFORE UPDATE ON exploration_nodes
    FOR EACH ROW EXECUTE FUNCTION bump_claim_generation();
