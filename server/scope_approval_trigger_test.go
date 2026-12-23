package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Approving a scope row that an agent requested with network_access wakes the
// planner with an approval trigger naming the granted host (#1690).
func TestOperatorScopeApprovalWakesPlanner(t *testing.T) {
	task := &Task{ID: "901", notify: make(chan struct{}, 1)}
	if !notifyScopeApproval(task, db.TaskScope{Kind: "subdomain", Domain: "api.example.test", ApprovedByOperator: true}) {
		t.Fatal("notifyScopeApproval reported no notification")
	}
	select {
	case <-task.notify:
	default:
		t.Fatal("the approval did not wake the task")
	}
	if !task.hasPendingApproval() {
		t.Fatal("no approval trigger queued")
	}
	events := task.drainTriggers()
	if len(events) != 1 || events[0].Kind != "approval" {
		t.Fatalf("triggers = %+v, want one approval trigger", events)
	}
	if !strings.Contains(events[0].Detail, "api.example.test") || !strings.Contains(events[0].Detail, "allowed") {
		t.Fatalf("approval trigger detail = %q, want the granted host and decision", events[0].Detail)
	}
}

// A row that is not operator-approved is not an approval, and a nil task is safe.
func TestScopeApprovalIgnoresUnapprovedRow(t *testing.T) {
	task := &Task{ID: "901", notify: make(chan struct{}, 1)}
	if notifyScopeApproval(task, db.TaskScope{Kind: "subdomain", Domain: "api.example.test"}) {
		t.Fatal("an unapproved scope row must not notify the planner")
	}
	if task.hasPendingApproval() {
		t.Fatal("an unapproved scope row queued an approval trigger")
	}
	if notifyScopeApproval(nil, db.TaskScope{Kind: "ip", Net: "203.0.113.9/32", ApprovedByOperator: true}) {
		t.Fatal("a nil task must not report a notification")
	}
}

// The trigger names an address for an IP row and a company id for a company row.
func TestScopeApprovalTargetLabel(t *testing.T) {
	id := int64(42)
	cases := []struct {
		name string
		ts   db.TaskScope
		want string
	}{
		{"subdomain", db.TaskScope{Kind: "subdomain", Domain: "api.example.test"}, "api.example.test"},
		{"ip", db.TaskScope{Kind: "ip", Net: "203.0.113.9/32"}, "203.0.113.9/32"},
		{"keyword", db.TaskScope{Kind: "keyword", Value: "acme"}, "acme"},
		{"company", db.TaskScope{Kind: "company", CompanyID: &id}, "company #42"},
		{"fallback", db.TaskScope{Kind: "app"}, "app"},
	}
	for _, c := range cases {
		if got := scopeApprovalTarget(c.ts); got != c.want {
			t.Errorf("%s: scopeApprovalTarget = %q, want %q", c.name, got, c.want)
		}
	}
}
