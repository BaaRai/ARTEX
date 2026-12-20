package server

import "testing"

// startThreeWorkers runs the grow fixture with workers=3, waits until all three
// loops hold a claim, then raises the setting to 8 without growing anything yet.
func startThreeWorkers(t *testing.T) (*Task, *Engine, int64) {
	t.Helper()
	m, task, e, stub := growWorkersFixture(t)
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	e.Run(t.Context(), task)
	waitClaimers(t, m, task, stub, []string{"work#1", "work#2", "work#3"})
	id := mustTaskID(t, task.ID)
	if got := e.taskWorkers(id); got != 3 {
		t.Fatalf("taskWorkers(%d)=%d after Run with workers=3, want 3", id, got)
	}
	if err := m.SetWorkers(8); err != nil {
		t.Fatal(err)
	}
	return task, e, id
}

// TestPlannerCapacityFollowsGrowWorkers: after a live grow from 3 to 8 loops,
// the planner's capacity accessor reports 8, so the next round's intent batch
// is sized to the grown pool.
func TestPlannerCapacityFollowsGrowWorkers(t *testing.T) {
	task, e, id := startThreeWorkers(t)
	if got := e.growWorkers(task); got != 8 {
		t.Fatalf("growWorkers=%d, want 8", got)
	}
	if got := e.startedWorkers(task.ID); got != 8 {
		t.Fatalf("startedWorkers=%d after grow, want 8", got)
	}
	if got := e.taskWorkers(id); got != 8 {
		t.Fatalf("taskWorkers(%d)=%d after growing to 8, want 8", id, got)
	}
}

// TestPlannerCapacityWithoutGrowStaysAtStartedCount is the twin: the setting is
// raised to 8 but no loop is grown, so the planner still sees the 3 loops that
// run, not the setting.
func TestPlannerCapacityWithoutGrowStaysAtStartedCount(t *testing.T) {
	task, e, id := startThreeWorkers(t)
	if got := e.startedWorkers(task.ID); got != 3 {
		t.Fatalf("startedWorkers=%d without a grow, want 3", got)
	}
	if got := e.taskWorkers(id); got != 3 {
		t.Fatalf("taskWorkers(%d)=%d without a grow, want 3", id, got)
	}
}
