package db

import (
	"strings"
	"testing"
)

// Retiring a hint flips only that active hint to retired (keeping it for
// audit), is idempotent, and never touches a non-hint node (I4).
func TestRetireHint(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("hint retire", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	id, err := es.AddNode(KindHint, map[string]any{"text": "pivot to auth"}, 0, "active", "human", nil)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := es.RetireHint(id, "covered by intent 3")
	if err != nil || !ok {
		t.Fatalf("retire = %v, %v", ok, err)
	}
	n, err := es.GetNode(id)
	if err != nil || n == nil || n.State != "consumed" || !strings.Contains(string(n.Payload), "covered by intent 3") {
		t.Fatalf("retired hint = %+v err=%v", n, err)
	}
	if ok, err := es.RetireHint(id, ""); err != nil || ok {
		t.Fatalf("second retire = %v, %v (want false, nil)", ok, err)
	}
	fact, err := es.AddNode(KindFact, map[string]any{"summary": "not a hint"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := es.RetireHint(fact, ""); err != nil || ok {
		t.Fatalf("retire on a fact = %v, %v (want false, nil)", ok, err)
	}
}
