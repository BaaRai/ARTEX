-- Task egress frozen from company grants: one domain or CIDR can be granted by
-- several approved companies, so a frozen entry is identified by the company
-- too. Re-approval then reconciles a company's entries instead of appending,
-- and removing one company's grant cannot delete another's identical entry.
ALTER TABLE task_scope_egress DROP CONSTRAINT IF EXISTS task_scope_egress_pkey;

-- NULL company_id (entries frozen before company attribution) compares equal
-- to itself, so repeated inserts stay idempotent.
CREATE UNIQUE INDEX IF NOT EXISTS task_scope_egress_task_kind_value_company
    ON task_scope_egress (task_id, kind, value, company_id) NULLS NOT DISTINCT;
