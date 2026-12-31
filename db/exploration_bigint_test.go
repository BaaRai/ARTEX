package db

import "testing"

// Regression: the node_id parameter was compared to the int literal 0, which made
// PostgreSQL infer int4 for $2. A BIGINT node id >= 2147483648 then failed pgx
// parameter encoding ("value out of range for type integer"). The explicit cast
// keeps the parameter bigint; this test covers both sides of the boundary.
func TestToolResultActivityContainingEvidenceBigNodeID(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	bigNodeID := int64(2147483648) // first id that does not fit in int4

	expID, err := d.CreateExploration("bigint node id", "regression for int4 inference on node_id")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	if _, err := d.Exec(`INSERT INTO exploration_nodes (id, exploration_id, kind, payload, state, worker, created_at, updated_at)
		VALUES ($1, $2, 'intent', '{}'::jsonb, 'done', 'worker-1', now(), now())`, bigNodeID, expID); err != nil {
		t.Fatalf("insert node with id %d: %v", bigNodeID, err)
	}
	line := "tool output line carrying the proof"
	if _, err := es.AppendActivity(Activity{
		NodeID: &bigNodeID, Worker: "worker", Kind: "tool_result", Tool: "Bash",
		Summary: line, Detail: line,
	}); err != nil {
		t.Fatal(err)
	}

	smallID, err := es.AddIntent(map[string]any{"summary": "small node"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := es.AppendActivity(Activity{
		NodeID: &smallID, Worker: "worker", Kind: "tool_result", Tool: "Bash",
		Summary: line, Detail: line,
	}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		node int64
		want bool
	}{
		{"at/above int4 boundary", bigNodeID, true},
		{"below int4 boundary", smallID, true},
		{"zero stays closed", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotID, _, ok, _, _, err := es.ToolResultActivityContainingEvidence(tc.node, []string{line}, []string{line})
			if err != nil {
				t.Fatalf("lookup node %d: %v", tc.node, err)
			}
			if ok != tc.want {
				t.Fatalf("lookup node %d: ok=%v, want %v (activity %d)", tc.node, ok, tc.want, gotID)
			}
			if tc.want && gotID == 0 {
				t.Fatalf("lookup node %d: ok but no activity id", tc.node)
			}
		})
	}
}
