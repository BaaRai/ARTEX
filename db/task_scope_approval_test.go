package db

import (
	"testing"
	"time"
)

// TestTaskScopeOperatorApprovalBackfillMigration0023 verifies that migration
// 0023 backfills approved_by_operator=true ONLY for legacy source='manual'
// rows while leaving source='agent' and source='auto' rows false.
func TestTaskScopeOperatorApprovalBackfillMigration0023(t *testing.T) {
	t.Parallel()
	dsn := scratchDSN(t, "ts_approval_0023")

	d, err := Open(dsn)
	if err != nil {
		t.Fatalf("initial Open: %v", err)
	}
	coID, _, _, _, _, err := d.Companies().CreateCompanyWithScope("Mig23 Corp", "", []ScopeInput{{Kind: "domain", Value: "mig23.test"}}, "test", true)
	if err != nil {
		t.Fatalf("CreateCompanyWithScope: %v", err)
	}
	task, err := d.CreateTaskWithOptions("mig23-task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}

	// Insert legacy pre-0023 rows directly with approved_by_operator=FALSE:
	// - manual domain, IP, and company rows -> MUST become TRUE
	// - agent domain and IP rows -> MUST stay FALSE
	// - auto domain and IP rows -> MUST stay FALSE
	stmts := []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'manual-legacy.test', 'manual', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.10/32'::cidr, 'manual', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, company_id, source, approved_by_operator) VALUES ($1, 'company', $2, 'manual', FALSE)`, []any{task.ID, coID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'agent-legacy.test', 'agent', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.20/32'::cidr, 'agent', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, domain, source, approved_by_operator) VALUES ($1, 'root_domain', 'auto-legacy.test', 'auto', FALSE)`, []any{task.ID}},
		{`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '198.51.100.30/32'::cidr, 'auto', FALSE)`, []any{task.ID}},
	}
	for _, st := range stmts {
		if _, err := d.Exec(st.sql, st.args...); err != nil {
			t.Fatalf("seed legacy row: %v", err)
		}
	}
	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version >= 23`); err != nil {
		t.Fatalf("delete migration 23 marker: %v", err)
	}
	d.Close()

	// Re-open so migration 0023 executes against the legacy rows.
	d2, err := Open(dsn)
	if err != nil {
		t.Fatalf("re-Open with migration 0023: %v", err)
	}
	defer d2.Close()

	rows, err := d2.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("ListTaskScope: %v", err)
	}
	if len(rows) != 7 {
		t.Fatalf("expected 7 task_scope rows, got %d", len(rows))
	}
	manualCount, agentCount, autoCount := 0, 0, 0
	for _, r := range rows {
		switch r.Source {
		case "manual":
			manualCount++
			if !r.ApprovedByOperator {
				t.Errorf("legacy manual row %+v was not backfilled to approved_by_operator=true", r)
			}
		case "agent":
			agentCount++
			if r.ApprovedByOperator {
				t.Errorf("legacy agent row %+v was unexpectedly marked approved_by_operator=true", r)
			}
		case "auto":
			autoCount++
			if r.ApprovedByOperator {
				t.Errorf("legacy auto row %+v was unexpectedly marked approved_by_operator=true", r)
			}
		default:
			t.Errorf("unexpected source %q", r.Source)
		}
	}
	if manualCount != 3 || agentCount != 2 || autoCount != 2 {
		t.Fatalf("unexpected source counts manual=%d agent=%d auto=%d", manualCount, agentCount, autoCount)
	}
}

// Two concurrent operator approvals that answer the same pending request
// settle one after the other: only the first reports ApprovedRequest, so the
// planner is woken once.
func TestConcurrentOperatorApprovalsAnswerRequestOnce(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "concurrent_scope_approval")
	as := d.Assets()

	for _, tc := range []struct{ name, kind, value string }{
		{"same row", "ip", "203.0.113.9"},
		{"covering grant", "cidr", "203.0.113.0/24"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTaskWithOptions(tc.name, "goal", TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := as.AddAgentScope(task.ID, "ip", "203.0.113.9", "requested", "agent"); err != nil {
				t.Fatal(err)
			}

			tx, err := d.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback() //nolint:errcheck
			first, err := (&AssetStore{db: as.db, company: as.company, tx: tx}).AddOperatorScope(task.ID, "ip", "203.0.113.9", "operator")
			if err != nil {
				t.Fatal(err)
			}
			if !first.ApprovedRequest {
				t.Fatal("the first approval did not answer the request")
			}

			var second TaskScope
			done := make(chan error, 1)
			go func() {
				var err error
				second, err = as.AddOperatorScope(task.ID, tc.kind, tc.value, "operator")
				done <- err
			}()
			select {
			case err := <-done:
				t.Fatalf("the second approval did not wait for the first (ApprovedRequest=%v, err=%v)", second.ApprovedRequest, err)
			case <-time.After(700 * time.Millisecond):
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the second approval did not proceed after the first committed")
			}
			if second.ApprovedRequest {
				t.Fatal("both approvals reported answering the same request")
			}
		})
	}
}

// A network_access request on a target discovery already recorded keeps the row
// auto and stores the request's reason. Any other agent write leaves it alone.
func TestNetworkRequestRecordedOnAutoRow(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "network_request_over_auto")
	as := d.Assets()

	for _, tc := range []struct{ name, reason, want string }{
		{"network request", NetworkRequestReason + "probe", NetworkRequestReason + "probe"},
		{"scope addition", "widened", "discovered"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTaskWithOptions(tc.name, "goal", TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if err := as.AddAutoScopeWithReason(task.ID, "ip", "", "", "203.0.113.9", "discovered"); err != nil {
				t.Fatal(err)
			}
			ts, err := as.AddAgentScope(task.ID, "ip", "203.0.113.9", tc.reason, "agent")
			if err != nil {
				t.Fatal(err)
			}
			if ts.Source != "auto" || ts.ApprovedByOperator {
				t.Fatalf("returned row = %+v, want the stored unapproved auto row", ts)
			}
			rows, err := as.ListTaskScope(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if len(rows) != 1 || rows[0].Source != "auto" || rows[0].Reason != tc.want || rows[0].ApprovedByOperator {
				t.Fatalf("rows = %+v, want one unapproved auto row with reason %q", rows, tc.want)
			}
		})
	}
}

// An approved row still marked expanded, as an archive can restore it, grants
// nothing, so it does not count as having answered a request it covers.
func TestExpandedGrantDoesNotAnswerRequest(t *testing.T) {
	t.Parallel()
	d := openScratchMigratedDB(t, "expanded_grant_request")
	as := d.Assets()
	task, err := d.CreateTaskWithOptions("expanded grant", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, net, source, expanded, approved_by_operator) VALUES ($1, 'cidr', '203.0.113.0/24'::cidr, 'agent', TRUE, TRUE)`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := as.AddAgentScope(task.ID, "ip", "203.0.113.9", "requested", "agent"); err != nil {
		t.Fatal(err)
	}
	ts, err := as.AddOperatorScope(task.ID, "ip", "203.0.113.9", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if !ts.ApprovedRequest {
		t.Fatal("approving the request did not count as answering it")
	}
}
