package db

import (
	"encoding/json"
	"strconv"
	"testing"
)

// ledgerPending inserts a pending intercept row mirroring production shape
// (audit seeded, as the interceptor writes it) and removes both the pending
// row and any ledger entries it produces at the end of the test.
func ledgerPending(t *testing.T, d *DB, taskID int64) int64 {
	t.Helper()
	var id int64
	err := d.QueryRow(`INSERT INTO intercept_pending
		(task_id, agent_name, tool_name, tool_input, status, audit)
		VALUES ($1, 'ledger-test', 'shell', '{"cmd":"echo hi"}', 'pending', '{"run_id":"r1","tool_use_id":"t1"}')
		RETURNING id`, strconv.FormatInt(taskID, 10)).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM decision_ledger WHERE pending_id=$1`, id) })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	return id
}

func TestDecisionLedgerCapturesResolution(t *testing.T) {
	d := openTargetDB(t)
	task, err := d.CreateTaskWithOptions("decision ledger", "trigger capture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	pid := ledgerPending(t, d, task.ID)
	ok, err := d.ResolveInterceptBy(pid, "allowed", "allow", "money path approved", "human", "auditor", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("ResolveInterceptBy did not settle the row")
	}

	rows, err := d.ListDecisionLedger(strconv.FormatInt(task.ID, 10), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("want exactly one ledger entry for the task, got %d", len(rows))
	}
	r := rows[0]
	if r.PendingID != pid {
		t.Errorf("pending_id = %d, want %d", r.PendingID, pid)
	}
	if r.Status != "allowed" || r.EffectiveAction != "allow" {
		t.Errorf("status/action = %q/%q, want allowed/allow", r.Status, r.EffectiveAction)
	}
	if r.DecidedBy != "human" || r.Approver != "auditor" || r.ApproverAddr != "203.0.113.9" {
		t.Errorf("actor = %q/%q/%q, want human/auditor/203.0.113.9", r.DecidedBy, r.Approver, r.ApproverAddr)
	}
	if r.Reason != "money path approved" {
		t.Errorf("reason = %q", r.Reason)
	}
	if len(r.ToolInput) == 0 {
		t.Error("tool_input not captured")
	}
	if r.Audit == nil {
		t.Fatal("audit not captured")
	}
	var amap map[string]any
	if err := json.Unmarshal([]byte(*r.Audit), &amap); err != nil {
		t.Fatalf("audit not valid json: %v", err)
	}
	if _, ok := amap["run_id"]; !ok {
		t.Errorf("audit missing run_id: %s", *r.Audit)
	}

	// The task filter must exclude entries of other tasks.
	other, err := d.ListDecisionLedger("no-such-task", 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(other) != 0 {
		t.Fatalf("filter by foreign task returned %d rows, want 0", len(other))
	}
	// GET /api/intercept/decisions encodes this slice: empty is [], not null.
	if b, _ := json.Marshal(other); string(b) != "[]" {
		t.Fatalf("empty ledger encodes as %s, want []", b)
	}
}

func TestDecisionLedgerIgnoresUpdatesAfterResolution(t *testing.T) {
	d := openTargetDB(t)
	task, err := d.CreateTaskWithOptions("decision ledger", "single capture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	pid := ledgerPending(t, d, task.ID)
	if _, err := d.ResolveInterceptBy(pid, "denied", "deny", "first", "human", "", ""); err != nil {
		t.Fatal(err)
	}
	// A second settle on an already-final row is a no-op; even a direct
	// status rewrite afterwards must not add another ledger entry.
	if _, err := d.ResolveInterceptBy(pid, "allowed", "allow", "second", "human", "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE intercept_pending SET status='timeout', decided_at=now() WHERE id=$1`, pid); err != nil {
		t.Fatal(err)
	}

	rows, err := d.ListDecisionLedger(strconv.FormatInt(task.ID, 10), 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("want exactly one ledger entry after repeated updates, got %d", len(rows))
	}
	if rows[0].Status != "denied" || rows[0].Reason != "first" {
		t.Errorf("ledger row drifted: status=%q reason=%q, want denied/first", rows[0].Status, rows[0].Reason)
	}
}

// Restoring an archive re-inserts its decided intercept rows, whose decisions
// the ledger already holds: the insert trigger must not log them twice. A row
// the restore turns from pending into timeout is a new decision and gets one.
func TestRestoreArchiveDoesNotRelogDecisions(t *testing.T) {
	d := openTargetDB(t)
	task := newPausedArchiveTask(t, d, "ledger archive restore")
	tid := strconv.FormatInt(task.ID, 10)
	decided, err := d.CreateDecidedIntercept(0, 0, tid, "ledger-test", "shell", []byte(`{"cmd":"id"}`), "allowed", "judge allow")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM decision_ledger WHERE pending_id=$1`, decided)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE id=$1`, decided)
	})
	pending := ledgerPending(t, d, task.ID)
	jobID, snapshot := archiveForRestore(t, d, task.ID)
	if _, err := d.RestoreTaskArchive(jobID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id     int64
		status string
	}{{decided, "allowed"}, {pending, "timeout"}} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM decision_ledger WHERE pending_id=$1`, c.id).Scan(&n); err != nil {
			t.Fatal(err)
		}
		var status string
		if err := d.QueryRow(`SELECT status FROM decision_ledger WHERE pending_id=$1 ORDER BY id DESC LIMIT 1`, c.id).Scan(&status); err != nil || n != 1 || status != c.status {
			t.Errorf("intercept %d: %d ledger entries (last %q, %v), want exactly one %q", c.id, n, status, err, c.status)
		}
	}
}
