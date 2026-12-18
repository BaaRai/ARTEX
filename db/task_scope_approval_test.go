package db

import "testing"

// Approving a scope row records the operator and the time (G6).
func TestOperatorScopeRecordsApprovalProvenance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("scope approval", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	as := d.Assets()
	ts, err := as.AddOperatorScopeBy(task.ID, "root_domain", "approved.example", "operator grant", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if ts.ApprovedBy != "alice" || ts.ApprovedAt == nil || ts.PromotedFrom != "operator" {
		t.Fatalf("returned row missing provenance: %+v", ts)
	}
	rows, err := as.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	var found *TaskScope
	for i := range rows {
		if rows[i].ID == ts.ID {
			found = &rows[i]
		}
	}
	if found == nil || found.ApprovedBy != "alice" || found.ApprovedAt == nil || found.PromotedFrom != "operator" {
		t.Fatalf("listed row missing provenance: %+v", found)
	}
}
