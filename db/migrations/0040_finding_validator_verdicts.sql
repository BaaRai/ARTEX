-- A2: blind independent validator verdicts.
--
-- A validator is a separate worker from the finder. Its prose is deliberately
-- not trusted to promote a finding: the verdict, its executed control and
-- reproduction traffic IDs, and the A1 assertion results are the machine inputs.
-- This table records the verdict; the executed traffic must still be bound to
-- the finding with the matching role before verification can pass.

CREATE TABLE IF NOT EXISTS finding_validator_verdicts (
    id BIGSERIAL PRIMARY KEY,
    finding_id BIGINT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    validator TEXT NOT NULL,
    verdict TEXT NOT NULL CHECK (verdict IN ('agree','reject','inconclusive')),
    reason TEXT NOT NULL DEFAULT '',
    baseline_traffic_id TEXT NOT NULL DEFAULT '',
    verification_traffic_id TEXT NOT NULL DEFAULT '',
    node_id BIGINT REFERENCES exploration_nodes(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_validator_verdicts_finding
    ON finding_validator_verdicts(finding_id, id DESC);

-- 'validates' is a structural edge from the validator's fact node to the
-- finding node. Older installs have an inline auto-named rel CHECK (and some
-- have the named ck_edge_rel from the 'covers' retrofit), so detect and replace
-- whichever is present rather than assuming a constraint name.
DO $$
DECLARE cname text;
BEGIN
    SELECT conname INTO cname FROM pg_constraint
     WHERE conrelid='exploration_edges'::regclass AND contype='c'
       AND pg_get_constraintdef(oid) LIKE '%rel%'
       AND pg_get_constraintdef(oid) NOT LIKE '%validates%';
    IF cname IS NOT NULL THEN
        EXECUTE 'ALTER TABLE exploration_edges DROP CONSTRAINT '||quote_ident(cname);
        ALTER TABLE exploration_edges ADD CONSTRAINT ck_edge_rel
            CHECK (rel IN ('spawns','derived_from','yields','proves','covers','validates'));
    END IF;
END $$;
