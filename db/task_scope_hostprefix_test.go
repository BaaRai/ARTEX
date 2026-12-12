package db

import "testing"

// A host prefix (/32, /128) is an ip row whatever kind the caller sent. The
// approval banner re-submits an agent ip row as kind=ip value=x/32; storing that
// as cidr missed the ON CONFLICT key, so the agent row stayed unapproved and a
// duplicate cidr row was inserted.
func TestTaskScopeHostPrefixIsIP(t *testing.T) {
	d, err := Open(scratchDSN(t, "ts_hostprefix"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	task, err := d.CreateTaskWithOptions("hostprefix-task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	a := d.Assets()
	if _, err := a.AddAgentScope(task.ID, "ip", "198.51.100.40", "agent", "agent"); err != nil {
		t.Fatalf("AddAgentScope: %v", err)
	}
	for _, in := range []struct{ kind, value string }{
		{"ip", "198.51.100.40/32"},   // banner approval of the agent row
		{"cidr", "198.51.100.41/32"}, // operator types a host as cidr
		{"cidr", "2001:db8::1/128"},
		{"cidr", "198.51.100.0/24"},
	} {
		if _, err := a.AddOperatorScope(task.ID, in.kind, in.value, "op"); err != nil {
			t.Fatalf("AddOperatorScope(%s,%s): %v", in.kind, in.value, err)
		}
	}
	rows, err := a.ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	want := map[string]string{
		"198.51.100.40/32": "ip", "198.51.100.41/32": "ip",
		"2001:db8::1/128": "ip", "198.51.100.0/24": "cidr",
	}
	if len(rows) != len(want) {
		t.Fatalf("got %d rows, want %d (duplicate row?): %+v", len(rows), len(want), rows)
	}
	for _, r := range rows {
		if want[r.Net] != r.Kind || !r.ApprovedByOperator {
			t.Errorf("row %s: kind=%s approved=%v, want kind=%s approved=true", r.Net, r.Kind, r.ApprovedByOperator, want[r.Net])
		}
	}
}
