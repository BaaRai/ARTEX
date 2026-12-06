package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Audit R5: under a stalled egress the planner re-proposed the identical probe
// every round (~20x per goal). An exact-summary duplicate over a LIVE intent
// folds into the existing node instead of stacking copies; once that intent is
// done, the same summary may be planned again.
func TestAddOneIntentFoldsLiveDuplicateSummary(t *testing.T) {
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTaskWithOptions("dedup", "fold duplicate intents", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ts := d.Exploration(task.ExplorationID)
	tsx := NewToolSet(ts, "planner")

	id1, err := tsx.addOneIntent(intentItem{Summary: "probe admin endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	id2, err := tsx.addOneIntent(intentItem{Summary: "  Probe ADMIN endpoint  "})
	if err != nil {
		t.Fatal(err)
	}
	if id1 != id2 {
		t.Fatalf("duplicate summary created a second intent: %d vs %d", id1, id2)
	}
	intents, err := ts.ListByKind(db.KindIntent, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("expected exactly 1 live intent node, got %d", len(intents))
	}

	// Once the first one is done, the same summary may be planned afresh.
	if err := ts.SetNodeState(id1, "done"); err != nil {
		t.Fatal(err)
	}
	id3, err := tsx.addOneIntent(intentItem{Summary: "probe admin endpoint"})
	if err != nil {
		t.Fatal(err)
	}
	if id3 == id1 {
		t.Fatalf("a done intent must not absorb a fresh plan (both %d)", id3)
	}
}
