package db

import (
	"encoding/json"
	"testing"
)

func TestMergeIntentPayload(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("merge intent payload", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	id, err := es.AddNode(KindIntent, map[string]any{"summary": "probe the upload endpoint"}, 1, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.MergeIntentPayload(id, map[string]any{
		"write_counts": map[string]any{"facts": 2, "assets": 1, "findings": 0, "total": 3},
	}); err != nil {
		t.Fatal(err)
	}
	n, err := es.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("get node: %v", err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["summary"] != "probe the upload endpoint" {
		t.Fatalf("merge dropped the existing payload: %+v", p)
	}
	wc, _ := p["write_counts"].(map[string]any)
	if wc["total"] != float64(3) || wc["facts"] != float64(2) {
		t.Fatalf("write_counts not merged: %+v", p)
	}
}
