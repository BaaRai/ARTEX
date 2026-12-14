package db

import (
	"context"
	"fmt"
	"math"
	"testing"
	"time"
)

// TestCellCostsAggregation pins the onda 2.3 per-cell accounting spec:
// attribution is EXACT via llm_records.session_id (no temporal window):
//
//	exp<N>-worker-i<I>  -> cell "intent <I>", IntentID=I
//	exp<N>-planner      -> "planning"
//	exp<N>-main(-s<K>)  -> "main"
//	exp<N>-goals        -> "goals"
//	exp<N>-compactor    -> "compaction"
//	anything else       -> the worker column value (lane), or "unattributed"
//
// Cost reuses the Task 5 semantics (LEFT JOIN llm_profiles by profile_name,
// every group needs all four price columns to bill, otherwise its contribution
// is 0 — never NaN). Findings attach to the intent that yielded them; the
// consistency invariant sum(Calls) == count(*) of the task's llm_records must
// hold because every new session format still lands in some bucket.
func TestCellCostsAggregation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	// findings carries FKs to tasks.id and exploration_nodes.id, so the fixture
	// uses a real task and a real exploration node; taskID stays a numeric
	// string for the query's ::bigint cast. The sweep is a no-op until the
	// fixture exists below, so the first pass only clears stale rows.
	var (
		task   *Task
		taskID string
		nodeID int64
	)
	sweep := func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id='987654'`)
		if task != nil {
			_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, taskID)
			_, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, task.ID)
			_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, nodeID)
			_ = d.DeleteTask(task.ID)
		}
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name IN ('cc-priced', 'cc-unpriced')`)
	}
	sweep()
	t.Cleanup(sweep)

	task, err = d.CreateTaskWithOptions("t-cell-costs", "per-cell cost aggregation fixture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	taskID = fmt.Sprint(task.ID)
	nodeID, err = d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "cell-costs intent"}, 0, nil, "worker-1")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := d.Exec(`INSERT INTO llm_profiles(name, format, model) VALUES ('cc-priced', 'anthropic', 'claude-x'), ('cc-unpriced', 'openai', 'gpt-y')`); err != nil {
		t.Fatalf("seed profiles: %v", err)
	}
	if _, err := d.Exec(`UPDATE llm_profiles SET price_input_per_m=0.30, price_output_per_m=1.20, price_cache_read_per_m=0.006, price_cache_write_per_m=0.375 WHERE name='cc-priced'`); err != nil {
		t.Fatalf("price profile: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Microsecond)
	seed := func(session, worker, profile string, in, out, cr, cw int) {
		_, err := d.ExecContext(context.Background(),
			`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_read, cache_write, status)
			 VALUES ($1,$2,'m',$3,$4,$5,$6,$7,$8,$9,'ok')`,
			now, worker, profile, taskID, session, in, out, cr, cw)
		if err != nil {
			t.Fatalf("seed record (%s): %v", session, err)
		}
	}
	// intent nodeID: three distinct calls on the priced profile (cost must sum).
	sess := fmt.Sprintf("exp7-worker-i%d", nodeID)
	seed(sess, "worker", "cc-priced", 1_000_000, 500_000, 0, 0)
	seed(sess, "worker", "cc-priced", 2_000_000, 100_000, 50_000, 0)
	seed(sess, "worker", "cc-priced", 3_000_000, 100_000, 0, 70_000)
	// Fixed lanes.
	seed("exp7-planner", "planner", "cc-unpriced", 400_000, 40_000, 0, 0)
	seed("exp7-main-s2", "main", "cc-unpriced", 500_000, 50_000, 0, 0)
	seed("exp7-goals", "goals", "cc-unpriced", 600_000, 60_000, 0, 0)
	seed("exp7-compactor", "compactor", "cc-unpriced", 900_000, 90_000, 0, 0)
	// Resto -> worker column value.
	seed("judge-tok-1", "judge", "cc-unpriced", 700_000, 70_000, 0, 0)
	// Unknown session shape -> still attributed (by its worker lane).
	seed("rogue-session-xyz", "explorer", "cc-unpriced", 800_000, 80_000, 0, 0)

	// One finding the intent yielded, recorded the way production does it:
	// findings.node_id is a new kind='finding' node linked by a yields edge.
	if _, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{
		TaskID: task.ID, IntentID: nodeID, VulnClass: "sqli", Name: "cell-costs finding",
		Severity: "medium", Summary: "s", Evidence: "e", Worker: "worker-1",
	}); err != nil {
		t.Fatalf("seed finding: %v", err)
	}

	rows, err := d.CellCosts(context.Background(), taskID)
	if err != nil {
		t.Fatalf("CellCosts: %v", err)
	}

	byCell := map[string]CellRow{}
	for _, r := range rows {
		if _, dup := byCell[r.Cell]; dup {
			t.Errorf("duplicate cell %q in %+v", r.Cell, rows)
		}
		byCell[r.Cell] = r
	}
	if len(rows) != 7 {
		t.Fatalf("cells = %+v, want 7 distinct cells", rows)
	}

	// intent cell: exact token sums, IntentID, findings merge, exact priced cost.
	wantCell := fmt.Sprintf("intent %d", nodeID)
	got := byCell[wantCell]
	// input_tokens includes the 120k cached tokens: only 5.88M bill as fresh input.
	wantCost := 5_880_000/1e6*0.30 + 700_000/1e6*1.20 + 50_000/1e6*0.006 + 70_000/1e6*0.375
	if got.IntentID != nodeID || got.Calls != 3 || got.InputTokens != 6_000_000 ||
		got.OutputTokens != 700_000 || got.CacheRead != 50_000 || got.CacheWrite != 70_000 ||
		math.Abs(got.EstCostUSD-wantCost) > 1e-9 || got.Findings != 1 {
		t.Errorf("%s = %+v, want intent_id=%d calls=3 in=6000000 out=700000 cr=50000 cw=70000 cost=%v findings=1", wantCell, got, nodeID, wantCost)
	}
	for cell, wantIn := range map[string]int64{
		"planning":   400_000,
		"main":       500_000,
		"goals":      600_000,
		"compaction": 900_000,
		"judge":      700_000,
		"explorer":   800_000,
	} {
		r, ok := byCell[cell]
		if !ok {
			t.Errorf("cell %q missing from %+v", cell, rows)
			continue
		}
		if r.IntentID != 0 || r.Calls != 1 || r.InputTokens != wantIn || r.EstCostUSD != 0 || r.Findings != 0 {
			t.Errorf("cell %q = %+v, want calls=1 in=%d cost=0 (unpriced profile)", cell, r, wantIn)
		}
	}

	// Consistency invariant: every record lands in exactly one bucket.
	var total int
	if err := d.QueryRow(`SELECT count(*)::int FROM llm_records WHERE task_id=$1`, taskID).Scan(&total); err != nil {
		t.Fatal(err)
	}
	sum := 0
	for _, r := range rows {
		sum += r.Calls
	}
	if sum != total {
		t.Errorf("sum(Calls) = %d, want count(*) = %d (a session slipped through unattributed)", sum, total)
	}
}
