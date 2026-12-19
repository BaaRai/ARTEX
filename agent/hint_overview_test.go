package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A retired (consumed) hint stays in the graph for audit but is not listed to
// the planner again (I4).
func TestGraphOverviewHidesRetiredHints(t *testing.T) {
	ts := guardTaskStore(t)
	activeID, err := ts.AddNode(db.KindHint, map[string]any{"text": "active hint"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	retiredID, err := ts.AddNode(db.KindHint, map[string]any{"text": "retired hint"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := ts.RetireHint(retiredID, "addressed"); err != nil || !ok {
		t.Fatalf("retire = %v, %v", ok, err)
	}
	overview := NewToolSet(ts, "planner").graphOverviewData()
	hints, _ := overview["hints"].([]map[string]any)
	sawActive := false
	for _, h := range hints {
		if h["id"] == retiredID {
			t.Fatalf("retired hint still listed: %+v", h)
		}
		if h["id"] == activeID {
			sawActive = true
		}
	}
	if !sawActive {
		t.Fatalf("active hint missing from the overview: %+v", hints)
	}
}
