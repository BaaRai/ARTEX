package db

import (
	"context"
	"testing"
)

// Wave 22 lineage: report_finding carries fact_ids; each valid one becomes a
// fact --derived_from--> finding edge so the finding's parents are measurable
// (graph queries + the arm-C severity gauge). Unknown/non-fact ids are a caller
// error (same contract as intent_id); repeated ids are idempotent via the PK.
func TestRecordFindingLineageFactEdges(t *testing.T) {
	d := notifyTestDB(t)
	ctx := context.Background()

	tk, err := d.CreateTask("lineage test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })

	factNode := func(tag string) int64 {
		var id int64
		payload := `{"summary":"fact ` + tag + `"}`
		if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
			VALUES($1,'fact',$2,5,'confirmed','worker') RETURNING id`, tk.ExplorationID, payload).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	f1, f2 := factNode("f1"), factNode("f2")

	rec, err := d.Exploration(tk.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, Worker: "test", VulnClass: "IDOR", Name: "lineage case",
		Severity: "medium", Summary: "synthesis of two facts",
		FactIDs: []int64{f1, f1, f2}, // f1 repeated -> idempotent via PK
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, rec.FindingID)
		_, _ = d.DeleteFinding(rec.FindingID)
	})

	var parents int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges WHERE dst_id=$1 AND rel='derived_from'`, rec.NodeID).Scan(&parents); err != nil {
		t.Fatal(err)
	}
	if parents != 2 {
		t.Fatalf("finding parents = %d, want 2 (f1 deduplicated + f2)", parents)
	}

	// The upstream join the gauge reads must count the same two fact parents.
	var upstream int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_edges e
		JOIN exploration_nodes n ON n.id=e.src_id AND n.kind='fact'
		WHERE e.dst_id=$1 AND e.rel='derived_from'`, rec.NodeID).Scan(&upstream); err != nil {
		t.Fatal(err)
	}
	if upstream != 2 {
		t.Fatalf("upstream fact parents = %d, want 2", upstream)
	}

	// Non-fact id (an intent node) -> error, and the failed write leaves no
	// half-recorded finding (the transaction rolls back).
	var intentNode int64
	if err := d.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
		VALUES($1,'intent',$2,5,'open','worker') RETURNING id`, tk.ExplorationID, `{"summary":"i"}`).Scan(&intentNode); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exploration(tk.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: tk.ID, Worker: "test", VulnClass: "IDOR", Name: "bad parent",
		Severity: "low", Summary: "x", FactIDs: []int64{intentNode},
	}); err == nil {
		t.Fatal("expected error for non-fact parent id")
	}
	var orphans int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE name='bad parent'`).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Fatalf("failed write left %d finding(s) behind; transaction should roll back", orphans)
	}
}
