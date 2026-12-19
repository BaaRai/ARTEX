package db

import (
	"strings"
	"testing"
)

// TestTaskEgressGrants checks the gate-facing view of a task's approved
// egress: the task's own operator-approved unexpanded rows and the entries
// frozen by approved company grants, normalized as the sandbox proxy builds
// them. Unapproved and expanded rows grant nothing, and allow rules are not
// part of the set.
func TestTaskEgressGrants(t *testing.T) {
	dsn := scratchDSN(t, "egress_grants")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	var companyID, expID, taskID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Grant Corp', 'grant corp') RETURNING id`).Scan(&companyID); err != nil {
		t.Fatalf("insert company: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('grant fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('grants', 'grants', 'grants', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	seeds := []struct {
		stmt string
		args []any
	}{
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '192.0.2.5/32', 'manual', true)`, []any{taskID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'unapproved.test', 'agent', false)`, []any{taskID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator, expanded) VALUES ($1, 'subdomain', 'expanded.test', 'manual', true, true)`, []any{taskID}},
		{`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1, 'company', $2, 'manual', true)`, []any{taskID, companyID}},
		{`INSERT INTO task_scope_egress(task_id, kind, value, company_id) VALUES ($1, 'domain', '*.Lab.test', $2), ($1, 'cidr', '198.51.100.0/24', $2)`, []any{taskID, companyID}},
	}
	for _, s := range seeds {
		if _, err := d.Exec(s.stmt, s.args...); err != nil {
			t.Fatalf("seed (%s): %v", s.stmt, err)
		}
	}
	grants, err := d.TaskEgressGrants(taskID)
	if err != nil {
		t.Fatalf("TaskEgressGrants: %v", err)
	}
	byKind := map[string]map[string]bool{}
	for _, g := range grants {
		if byKind[g.Kind] == nil {
			byKind[g.Kind] = map[string]bool{}
		}
		byKind[g.Kind][g.Value] = true
	}
	for _, want := range []string{"lab.test"} {
		if !byKind["domain"][want] {
			t.Errorf("domains %v, want %s", byKind["domain"], want)
		}
	}
	for _, bad := range []string{"unapproved.test", "expanded.test", "*.lab.test", "*.Lab.test"} {
		if byKind["domain"][bad] {
			t.Errorf("domains %v, must not hold %s", byKind["domain"], bad)
		}
	}
	// net::text may render a /32 with or without the prefix length.
	cidrOK := false
	for v := range byKind["cidr"] {
		if strings.HasPrefix(v, "192.0.2.5") {
			cidrOK = true
		}
	}
	if !cidrOK {
		t.Errorf("cidrs %v, want the approved 192.0.2.5", byKind["cidr"])
	}
	for _, want := range []string{"198.51.100.0/24"} {
		if !byKind["cidr"][want] {
			t.Errorf("cidrs %v, want %s", byKind["cidr"], want)
		}
	}
	if len(byKind["cidr"]) != 2 {
		t.Errorf("cidrs %v, want exactly the approved ip and the frozen company range", byKind["cidr"])
	}
	if got, err := d.TaskEgressGrants(0); err != nil || got != nil {
		t.Errorf("TaskEgressGrants(0) = %v, %v, want nil, nil", got, err)
	}
}

// Re-approving a company reconciles its frozen egress instead of appending: a
// revoked company_scope entry stops granting, and an identical grant of another
// company survives the other company's re-approval.
func TestSnapshotCompanyEgressReconciles(t *testing.T) {
	dsn := scratchDSN(t, "egress_reconcile")
	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()

	var c1, c2, expID, taskID int64
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Recon One','recon one') RETURNING id`).Scan(&c1); err != nil {
		t.Fatalf("company 1: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO companies(name, nkey) VALUES ('Recon Two','recon two') RETURNING id`).Scan(&c2); err != nil {
		t.Fatalf("company 2: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO explorations(goal) VALUES ('reconcile fixture') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("exploration: %v", err)
	}
	if err := d.QueryRow(`INSERT INTO tasks(name, description, goal, exploration_id) VALUES ('recon','recon','recon',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("task: %v", err)
	}

	for _, company := range []int64{c1, c2} {
		if _, err := d.Exec(`INSERT INTO company_scope(company_id, kind, domain, raw, approved_by_operator) VALUES ($1,'domain','shared.test','shared.test',true)`, company); err != nil {
			t.Fatalf("company scope: %v", err)
		}
	}
	if err := snapshotCompanyEgress(d, taskID, []int64{c1, c2}); err != nil {
		t.Fatalf("first snapshot: %v", err)
	}
	// Company 1's inventory changes; re-approving only company 1 must not touch
	// company 2's identical frozen domain.
	if _, err := d.Exec(`UPDATE company_scope SET domain='one.test', raw='one.test' WHERE company_id=$1`, c1); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if err := snapshotCompanyEgress(d, taskID, []int64{c1}); err != nil {
		t.Fatalf("second snapshot: %v", err)
	}

	rows, err := d.Query(`SELECT COALESCE(company_id,0), value FROM task_scope_egress WHERE task_id=$1 ORDER BY value`, taskID)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	defer rows.Close()
	got := map[int64][]string{}
	for rows.Next() {
		var company int64
		var value string
		if err := rows.Scan(&company, &value); err != nil {
			t.Fatalf("scan: %v", err)
		}
		got[company] = append(got[company], value)
	}
	if strings.Join(got[c1], ",") != "one.test" {
		t.Errorf("company 1 egress = %v, want the reconciled [one.test]", got[c1])
	}
	if strings.Join(got[c2], ",") != "shared.test" {
		t.Errorf("company 2 egress = %v, want its surviving [shared.test]", got[c2])
	}
}
