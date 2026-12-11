package db

import (
	"fmt"
	"testing"
	"time"
)

// TestOperatorApprovalPromotesIPScopeRow pins the scope-approval round trip for
// ip/cidr rows. The approval banner lists each unapproved row and POSTs it back
// with its own kind and stored value; an ip row always stores its net with a
// prefix length (/32 or /128), so the approval must promote that row in place.
// Rewriting the kind to cidr for any value carrying a prefix length misses the
// task_scope unique key (which includes the kind) and inserts a duplicate,
// leaving the listed row unapproved: the banner never clears.
func TestOperatorApprovalPromotesIPScopeRow(t *testing.T) {
	d, assets, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })

	task, err := d.CreateTask("ip scope approval", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM task_scope WHERE task_id=$1`, task.ID) })
	t.Cleanup(func() { cleanupErr(t, "task", d.DeleteTask(task.ID)) })

	stamp := time.Now().UnixNano()
	ip := fmt.Sprintf("203.0.113.%d", 1+stamp%200) // TEST-NET-3
	net32 := ip + "/32"

	// The agent records an IP scope through add_task_scope: kind=ip, the net
	// carries the /32 suffix, coverage-only until an operator approves it.
	ts, err := assets.AddAgentScope(task.ID, "ip", ip, "planner declared a resolver", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if ts.Kind != "ip" || ts.Net != net32 || ts.ApprovedByOperator {
		t.Fatalf("agent ip scope unexpected: %+v", ts)
	}

	// The operator approves the exact row the banner lists: kind ip, the /32
	// net as stored. It must promote that row, not insert a cidr duplicate.
	ts, err = assets.AddOperatorScope(task.ID, "ip", net32, "operator approved")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedByOperator || ts.Source != "manual" || ts.Expanded {
		t.Fatalf("approval did not promote the row: %+v", ts)
	}

	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND COALESCE(net::text,'')=$2`, task.ID, net32).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("want exactly 1 scope row for %s, got %d: the approval inserted a duplicate kind instead of promoting the listed row", net32, count)
	}
	var kind string
	var approved bool
	if err := d.QueryRow(`SELECT kind, approved_by_operator FROM task_scope WHERE task_id=$1 AND COALESCE(net::text,'')=$2`, task.ID, net32).Scan(&kind, &approved); err != nil {
		t.Fatal(err)
	}
	if kind != "ip" || !approved {
		t.Fatalf("the promoted row must stay kind=ip and approved: kind=%q approved=%v", kind, approved)
	}

	// A cidr row keeps its own kind through the same round trip.
	cidr := fmt.Sprintf("198.51.100.%d/32", 1+stamp%200) // TEST-NET-2
	if _, err := assets.AddAgentScope(task.ID, "cidr", cidr, "planner widened scope", "agent"); err != nil {
		t.Fatal(err)
	}
	ts, err = assets.AddOperatorScope(task.ID, "cidr", cidr, "operator approved")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedByOperator || ts.Kind != "cidr" || ts.Expanded {
		t.Fatalf("cidr approval did not promote the row: %+v", ts)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND COALESCE(net::text,'')=$2`, task.ID, cidr).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("want exactly 1 scope row for %s, got %d", cidr, count)
	}
}
