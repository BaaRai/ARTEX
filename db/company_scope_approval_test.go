package db

import "testing"

// TestCompanyScopeApprovalBackfillMigration0025 runs migration 0025 against a
// company_scope table without approved_by_operator (the pre-0025 schema): every
// existing row must end up approved, so upgraded installations keep their
// current company egress, while a row written afterwards defaults to false.
func TestCompanyScopeApprovalBackfillMigration0025(t *testing.T) {
	dsn := scratchDSN(t, "cs_approval_0025")

	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	var companyID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Mig25 Corp', 'mig25 corp') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	stmts := []string{
		`ALTER TABLE company_scope DROP COLUMN IF EXISTS approved_by_operator`,
		`INSERT INTO company_scope(company_id, kind, domain, raw) VALUES ($1, 'domain', 'mig25.test', 'mig25.test')`,
		`INSERT INTO company_scope(company_id, kind, net, raw) VALUES ($1, 'ip', '192.0.2.25/32', '192.0.2.25')`,
		`INSERT INTO company_scope(company_id, kind, net, raw) VALUES ($1, 'cidr', '198.51.100.0/24', '198.51.100.0/24')`,
		`INSERT INTO company_scope(company_id, kind, value, raw) VALUES ($1, 'icp', 'icp25', 'ICP 25')`,
		`INSERT INTO company_scope(company_id, kind, value, raw) VALUES ($1, 'keyword', 'mig25', 'Mig25')`,
		`DELETE FROM schema_migrations WHERE version >= 25`,
	}
	for _, st := range stmts {
		var args []any
		if st[:6] == "INSERT" {
			args = []any{companyID}
		}
		if _, err := d.Exec(st, args...); err != nil {
			t.Fatalf("seed pre-0025 state (%s): %v", st, err)
		}
	}
	d.Close()

	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("re-Open with migration 0025: %v", err)
	}
	defer d2.Close()

	var approved, total int
	if err := d2.QueryRow(`
SELECT count(*) FILTER (WHERE approved_by_operator), count(*)
FROM company_scope WHERE company_id = $1`, companyID).Scan(&approved, &total); err != nil {
		t.Fatalf("read approved_by_operator after migration: %v", err)
	}
	if total != 5 || approved != 5 {
		t.Fatalf("backfill: approved=%d total=%d, want 5/5", approved, total)
	}

	var fresh bool
	if err := d2.QueryRow(`
INSERT INTO company_scope(company_id, kind, domain, raw) VALUES ($1, 'domain', 'after25.test', 'after25.test')
RETURNING approved_by_operator`, companyID).Scan(&fresh); err != nil {
		t.Fatalf("insert after migration: %v", err)
	}
	if fresh {
		t.Fatal("a row written after the migration defaulted to approved_by_operator=true")
	}
}
