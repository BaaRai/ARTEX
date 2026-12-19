package db

import "testing"

// Ingest dedup must find an already-recorded fact by (summary, detail) through
// the expression index, without paging the graph (H7).
func TestExistingFactKeys(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("fact dedup", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	if _, err := es.AddNode(KindFact, map[string]any{"summary": "open port 22", "detail": "banner SSH-2.0"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	// Same kind, different content: only summary/detail equality decides.
	if _, err := es.AddNode(KindFact, map[string]any{"summary": "cap", "detail": "held"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}

	keys := []FactDedupKey{
		{Summary: "open port 22", Detail: "banner SSH-2.0"},
		{Summary: "open port 22", Detail: "different"},
		{Summary: "never recorded", Detail: ""},
	}
	got, err := es.ExistingFactKeys(keys)
	if err != nil {
		t.Fatal(err)
	}
	if !got[keys[0].String()] {
		t.Fatalf("existing fact not found: %+v", got)
	}
	if got[keys[1].String()] || got[keys[2].String()] {
		t.Fatalf("false positives: %+v", got)
	}
	if empty, err := es.ExistingFactKeys(nil); err != nil || len(empty) != 0 {
		t.Fatalf("empty query = %+v err=%v", empty, err)
	}
}
