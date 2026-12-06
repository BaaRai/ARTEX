package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Onda 3.1 oracle lane accounting: the exp<N>-oracle session must surface as
// its own "oracle" cell in CellCosts, and its spend must count toward the
// task budget (TaskLLMSpend), exactly like planner/worker/judge lanes do.

func oracleLaneFixture(t *testing.T) (*DB, *Task, string) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	taskID := fmt.Sprintf("orcl-%d", time.Now().UnixNano())
	task, err := d.CreateTaskWithOptions("t-oracle-lane", "oracle lane attribution fixture", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task, taskID
}

func TestCellCostsOracleLane(t *testing.T) {
	d, task, _ := oracleLaneFixture(t)
	tid := fmt.Sprint(task.ID)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_records WHERE task_id=$1`, tid)
	})
	now := time.Now().UTC().Truncate(time.Microsecond)
	if _, err := d.ExecContext(context.Background(),
		`INSERT INTO llm_records (ts, worker, model, profile_name, task_id, session_id, input_tokens, output_tokens, cache_read, cache_write, status)
		 VALUES ($1,'oracle','m',NULL,$2,'exp9-oracle',1200,300,0,0,'ok')`, now, tid); err != nil {
		t.Fatalf("seed oracle record: %v", err)
	}
	rows, err := d.CellCosts(context.Background(), tid)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Cell == "oracle" {
			if r.Calls != 1 || r.IntentID != 0 {
				t.Fatalf("oracle cell = %+v, want 1 call and no intent attribution", r)
			}
			return
		}
	}
	t.Fatalf("no \"oracle\" cell among %d rows: %+v", len(rows), rows)
}

func TestTaskLLMSpendCountsOracle(t *testing.T) {
	_, _, taskID := oracleLaneFixture(t)
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, taskID) })
	if err := d.InsertLLMUsage(&LLMUsage{TaskID: taskID, Worker: "oracle", InputTokens: 25, OutputTokens: 5, Status: "ok"}); err != nil {
		t.Fatal(err)
	}
	tokens, turns, err := d.TaskLLMSpend(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if tokens != 30 || turns != 1 {
		t.Fatalf("tokens=%d turns=%d, want the oracle row counted (30 tokens, 1 turn)", tokens, turns)
	}
}
