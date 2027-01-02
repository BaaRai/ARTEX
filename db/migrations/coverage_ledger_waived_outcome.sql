-- Allow operator-only 'waived' outcome on coverage_ledger so operator waivers
-- close stale needs_follow_up gaps without marking an untested risk class as
-- examined in BuildCoverageLedger.
DO $$
DECLARE c record;
BEGIN
    FOR c IN
        SELECT con.conname
        FROM pg_constraint con
        WHERE con.conrelid = 'coverage_ledger'::regclass
          AND con.contype = 'c'
          AND pg_get_constraintdef(con.oid) LIKE '%outcome%'
    LOOP
        EXECUTE format('ALTER TABLE coverage_ledger DROP CONSTRAINT %I', c.conname);
    END LOOP;
    ALTER TABLE coverage_ledger
        ADD CONSTRAINT coverage_ledger_outcome_check
        CHECK (outcome IN ('reported','no_issue_found','ruled_out','not_applicable','needs_follow_up','waived'));
END $$;
