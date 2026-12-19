package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A finished intent's persisted write breakdown must reach the planner's
// recent_done_intents view (C4), or "exhausted after zero writes" is
// indistinguishable from real coverage.
func TestCompactIntentsIncludesWriteCounts(t *testing.T) {
	n := &db.Node{ID: 7, Kind: db.KindIntent, State: "exhausted", Payload: []byte(`{"summary":"probe upload","write_counts":{"facts":0,"assets":2,"findings":1,"total":3}}`)}
	out := compactIntents([]*db.Node{n}, nil, nil)
	if len(out) != 1 {
		t.Fatalf("want one entry, got %+v", out)
	}
	wc, _ := out[0]["write_counts"].(map[string]any)
	if wc["total"] != float64(3) || wc["assets"] != float64(2) {
		t.Fatalf("write_counts dropped from the compact intent: %+v", out[0])
	}
}
