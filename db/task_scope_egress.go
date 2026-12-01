package db

import "database/sql"

// egressExecer is satisfied by *DB, *sql.DB and *sql.Tx.
type egressExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

// ScopeEgress is one materialized egress entry an operator approval granted.
type ScopeEgress struct {
	Kind  string // domain|cidr
	Value string
}

// snapshotCompanyEgressSQL freezes the domains and CIDRs a company grant covers
// right now: its company_scope rows plus the domains/IPs attributed to it. The
// sandbox proxy reads task_scope_egress, so inventory written after this point
// (add_company_scope, new attributed assets) cannot widen an approved task.
const snapshotCompanyEgressSQL = `
INSERT INTO task_scope_egress(task_id, kind, value, company_id)
SELECT $1, e.kind, e.value, e.company_id
FROM (
    SELECT 'domain' AS kind, lower(trim(cs.domain)) AS value, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind = 'domain' AND COALESCE(cs.domain, '') <> ''
    UNION ALL
    SELECT 'cidr', cs.net::text, cs.company_id
    FROM company_scope cs
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = cs.company_id
    WHERE cs.kind IN ('ip', 'cidr') AND cs.net IS NOT NULL
    UNION ALL
    SELECT 'domain', lower(trim(a.root_domain)), a.company_id
    FROM assets a
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = a.company_id
    WHERE COALESCE(a.root_domain, '') <> ''
    UNION ALL
    SELECT 'domain', lower(trim(a.domain)), a.company_id
    FROM assets a
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = a.company_id
    WHERE COALESCE(a.domain, '') <> ''
    UNION ALL
    SELECT 'cidr', trim(a.ip), a.company_id
    FROM assets a
    JOIN unnest($2::bigint[]) AS ids(id) ON ids.id = a.company_id
    WHERE COALESCE(a.ip, '') <> ''
) e
WHERE e.value <> ''
ON CONFLICT DO NOTHING`

// snapshotCompanyEgress records the current inventory of every given company as
// task egress. Call it only from an operator-approval path.
func snapshotCompanyEgress(ex egressExecer, taskID int64, companyIDs []int64) error {
	if taskID <= 0 || len(companyIDs) == 0 {
		return nil
	}
	_, err := ex.Exec(snapshotCompanyEgressSQL, taskID, companyIDs)
	return err
}

// CompanyEgressForTask returns the frozen entries one operator-approved company
// grant gave this task. A company without entries grants no egress.
func (d *DB) CompanyEgressForTask(taskID, companyID int64) ([]ScopeEgress, error) {
	rows, err := d.Query(`
SELECT kind, value FROM task_scope_egress
WHERE task_id=$1 AND company_id=$2
ORDER BY kind, value`, taskID, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeEgress
	for rows.Next() {
		var e ScopeEgress
		if err := rows.Scan(&e.Kind, &e.Value); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
