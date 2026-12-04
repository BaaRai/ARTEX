package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// An edge round is skipped only when no trigger is pending, the graph matches
// what the last clean round left behind, and the operator has not resumed since.
func TestPlannerSkipsUnchangedGraphEdge(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	created, err := m.CreateTaskWithOptions("unchanged-graph probe", "probe goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	tt, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	store := tt.Store
	e := NewEngine(m)
	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("must plan before any round is recorded")
	}
	e.rememberGraph(tt)
	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("off by default: an unchanged graph must still plan")
	}
	t.Setenv("ARTEX_PLANNER_SKIP_UNCHANGED", "1")
	e.graphFP.Delete(tt.ID)
	if _, err := store.AddGoal(map[string]any{"summary": "g1"}, "seed"); err != nil {
		t.Fatal(err)
	}

	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("no recorded round yet: must plan")
	}
	e.rememberGraph(tt)
	if !e.graphUnchangedSinceRound(tt) {
		t.Fatal("same graph, no trigger: the edge round must be skipped")
	}

	t.Setenv("ARTEX_PLANNER_SKIP_UNCHANGED", "0")
	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("explicitly off must always plan")
	}
	t.Setenv("ARTEX_PLANNER_SKIP_UNCHANGED", "1")

	tt.NotifyDone(42)
	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("a pending worker-done trigger must plan even on an unchanged graph")
	}
	tt.drainTriggers()

	tt.planResets.Add(1)
	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("a Resume since the last round must plan")
	}
	e.rememberGraph(tt)

	if _, err := store.AddIntent(map[string]any{"summary": "i1"}, 0, nil, "seed"); err != nil {
		t.Fatal(err)
	}
	if e.graphUnchangedSinceRound(tt) {
		t.Fatal("a graph change must plan")
	}
}
