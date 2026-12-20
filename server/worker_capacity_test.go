package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// TestTaskWorkersPinsPerTaskCount pins the server-side per-task worker count: a
// started task reports the count recorded for it, while a task with no recorded
// count falls back to the configured Manager.Workers(). This kills the mutant that
// makes taskWorkers always return e.m.Workers() (the started task would then report
// the configured count, not its own).
func TestTaskWorkersPinsPerTaskCount(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer pg.Close()

	m := &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}
	// Configured fleet-wide default, distinct from the per-task count below.
	const configured, perTask = 5, 20
	orig := m.Workers()
	if err := m.SetWorkers(configured); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetWorkers(orig) })

	e := NewEngine(m)
	// The engine records the count under the task's string id (engine.Run stores
	// t.ID); taskWorkers loads by the same key.
	e.workerCount.Store("42", perTask)

	if got := e.taskWorkers(42); got != perTask {
		t.Fatalf("taskWorkers(42) = %d, want the recorded per-task count %d", got, perTask)
	}
	// Positive twin: a task with no recorded count falls back to the configured
	// setting, not the per-task count of some other task.
	if got := e.taskWorkers(99); got != configured {
		t.Fatalf("taskWorkers(99) = %d, want the configured fallback %d", got, configured)
	}
}

// TestPlannerCapacityNeedsReseed pins the edit-preserving decision of the one-time
// worker-capacity reseed: it fires only when the live row still holds the exact
// pre-capacity default, and is a no-op for an already-migrated row or an operator
// edit.
func TestPlannerCapacityNeedsReseed(t *testing.T) {
	const prev, next = "PREV default body", "NEXT default body"
	// Fires: the row is the unmodified pre-capacity default.
	if !plannerCapacityNeedsReseed(prev, prev, next) {
		t.Fatal("unmodified pre-capacity default must be reseeded")
	}
	// Positive twin 1: already on the new default — nothing to do.
	if plannerCapacityNeedsReseed(next, prev, next) {
		t.Fatal("a row already on the new default must not be reseeded")
	}
	// Positive twin 2: an operator edit is kept.
	if plannerCapacityNeedsReseed("operator edited body", prev, next) {
		t.Fatal("an operator-edited row must be kept")
	}
}

// reseedTestServer builds a Server over the shared test PG and restores the
// planner prompt and the reseed flag after the test.
func reseedTestServer(t *testing.T) (*Server, int64) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	s := &Server{m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}}}
	a, err := pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		t.Fatalf("planner agent missing: %v", err)
	}
	origPrompt, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		t.Fatal(err)
	}
	origFlag, _, _ := pg.GetSetting("planner_prompt_worker_capacity_v1")
	t.Cleanup(func() {
		if origPrompt != "" {
			_, _ = pg.ResetPromptToDefault(a.ID, origPrompt)
		}
		_ = pg.SetSetting("planner_prompt_worker_capacity_v1", origFlag)
		pg.Close()
	})
	return s, a.ID
}

// TestReseedPlannerPromptCapacityUpdatesUnmodifiedDefault: a live row still on the
// pre-capacity built-in default is refreshed to the new worker-capacity default.
func TestReseedPlannerPromptCapacityUpdatesUnmodifiedDefault(t *testing.T) {
	s, agentID := reseedTestServer(t)
	prev := agent.PlannerPromptPreWorkerCapacity()
	next := agent.BuiltinPromptSeeds()["planner"]
	if prev == next {
		t.Fatal("pre-capacity default equals the new default; fixture cannot distinguish them")
	}
	if _, err := s.m.pg.ResetPromptToDefault(agentID, prev); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetSetting("planner_prompt_worker_capacity_v1", ""); err != nil {
		t.Fatal(err)
	}

	s.reseedPlannerPromptCapacity()

	got, err := s.m.pg.CurrentPrompt(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if got != next {
		t.Fatalf("unmodified default was not refreshed to the worker-capacity default:\ngot:  %q\nwant: %q", got, next)
	}
	if v, _, _ := s.m.pg.GetSetting("planner_prompt_worker_capacity_v1"); v != "true" {
		t.Fatalf("reseed flag = %q, want %q", v, "true")
	}
}

// TestReseedPlannerPromptCapacityKeepsOperatorEdit: an operator-edited row is left
// byte-for-byte unchanged (the positive twin of the unmodified case).
func TestReseedPlannerPromptCapacityKeepsOperatorEdit(t *testing.T) {
	s, agentID := reseedTestServer(t)
	const edited = "You are the planner. [operator-customized body] at most 4 highest-value ones."
	if _, err := s.m.pg.ResetPromptToDefault(agentID, edited); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetSetting("planner_prompt_worker_capacity_v1", ""); err != nil {
		t.Fatal(err)
	}

	s.reseedPlannerPromptCapacity()

	got, err := s.m.pg.CurrentPrompt(agentID)
	if err != nil {
		t.Fatal(err)
	}
	if got != edited {
		t.Fatalf("operator-edited prompt was overwritten:\ngot:  %q\nwant: %q", got, edited)
	}
}
