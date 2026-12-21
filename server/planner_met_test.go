package server

import (
	"encoding/json"
	"strconv"
	"sync/atomic"
	"testing"
)

// plannerMetFixture creates a running task and a terminal-hook counter.
func plannerMetFixture(t *testing.T) (e *Engine, task *Task, id int64, notified *atomic.Int32) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	created, err := m.CreateTask("planner met", "planner met goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	id, err = strconv.ParseInt(created.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(id) })
	if _, err := m.pg.Exec(`UPDATE tasks SET status='running' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}
	var ok bool
	task, ok = m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	notified = &atomic.Int32{}
	m.SetTerminalHook(func(string) { notified.Add(1) })
	return NewEngine(m), task, id, notified
}

// judgedDoneEvents returns the payloads of the task_llm_judged_done activity rows.
func judgedDoneEvents(t *testing.T, task *Task) []map[string]any {
	t.Helper()
	rows, _, err := task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, r := range rows {
		if r.Kind != "task_llm_judged_done" {
			continue
		}
		var p map[string]any
		if err := json.Unmarshal(r.Metadata, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// Race R1: the planner judges "all met" after another writer already settled the
// task as timeout. The guarded write loses: status and end_reason stay, and the
// terminal notification fired once (for the timeout), not twice.
func TestPlannerMetAfterTimeoutKeepsTimeout(t *testing.T) {
	e, task, id, notified := plannerMetFixture(t)
	if won, err := e.m.SetTaskStatusGuarded(task.ID, "timeout", ""); err != nil || !won {
		t.Fatalf("timeout settle won=%v err=%v", won, err)
	}
	e.settlePlannerMet(task, "all met")
	var status, endReason string
	if err := e.m.pg.QueryRow(`SELECT status, end_reason FROM tasks WHERE id=$1`, id).Scan(&status, &endReason); err != nil {
		t.Fatal(err)
	}
	if status != "timeout" || endReason != "" {
		t.Fatalf("status=%q end_reason=%q, want timeout and empty", status, endReason)
	}
	if n := notified.Load(); n != 1 {
		t.Fatalf("notifyTerminal count=%d, want 1", n)
	}
	ev := judgedDoneEvents(t, task)
	if len(ev) != 1 || ev[0]["won"] != false {
		t.Fatalf("task_llm_judged_done events=%v, want exactly one with won=false", ev)
	}
}

// Twin: with nothing settled first, the planner's judgement wins and records goal_met.
func TestPlannerMetSettlesDone(t *testing.T) {
	e, task, id, notified := plannerMetFixture(t)
	e.settlePlannerMet(task, "all met")
	var status, endReason string
	if err := e.m.pg.QueryRow(`SELECT status, end_reason FROM tasks WHERE id=$1`, id).Scan(&status, &endReason); err != nil {
		t.Fatal(err)
	}
	if status != "done" || endReason != "goal_met" {
		t.Fatalf("status=%q end_reason=%q, want done and goal_met", status, endReason)
	}
	if n := notified.Load(); n != 1 {
		t.Fatalf("notifyTerminal count=%d, want 1", n)
	}
	ev := judgedDoneEvents(t, task)
	if len(ev) != 1 || ev[0]["won"] != true {
		t.Fatalf("task_llm_judged_done events=%v, want exactly one with won=true", ev)
	}
}
