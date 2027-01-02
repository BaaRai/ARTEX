package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// The planner owns no intent, so a fact it records about its own tool output must
// still be corroberated by a tool_result in the task (tied to the task root, not
// to an intent) and must be able to prove a planner-only goal.
func TestPlannerRecordFactWithoutIntentUsesTaskToolResult(t *testing.T) {
	store := guardTaskStore(t)
	root := addGuardNode(t, store, db.KindFact, map[string]any{"summary": "task root"}, "confirmed")
	step, err := store.AppendActivity(db.Activity{
		NodeID: &root, Worker: "planner", Kind: "tool_result", Tool: "Read", Detail: "Hello ARTEX from uploads/test.txt",
	})
	if err != nil {
		t.Fatal(err)
	}

	planner := NewToolSet(store, "planner")
	planner.SetOwnerNode(root) // the task root, not an intent
	input := `{"summary":"read the uploaded file","detail":"read uploads/test.txt with the Read tool","evidence":"Hello ARTEX from uploads/test.txt","source":"tool_output","confidence":"observed"}`
	result := callGuardTool(t, planner.recordFact(), input)
	if result.IsError {
		t.Fatalf("record_fact: %s", result.Flatten())
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(result.Flatten(), "fact recorded: "), 10, 64)
	if err != nil {
		t.Fatalf("parse fact id: %v (%q)", err, result.Flatten())
	}
	fact, err := store.GetNode(id)
	if err != nil || fact == nil {
		t.Fatalf("read fact %d: %v", id, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(fact.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["provenance"] != "recorded_activity" {
		t.Errorf("provenance = %v (note %v), want recorded_activity", payload["provenance"], payload["provenance_note"])
	}
	if got := payload["provenance_activity_id"]; got != float64(step) {
		t.Errorf("provenance_activity_id = %v, want %d", got, step)
	}
	if payload["source"] != "tool_output" || payload["confidence"] != "observed" {
		t.Errorf("fact not usable as proof: source=%v confidence=%v", payload["source"], payload["confidence"])
	}
}

func TestPlannerToolsIncludeRecordFact(t *testing.T) {
	store := guardTaskStore(t)
	planner := NewToolSet(store, "planner")
	for _, tool := range planner.PlannerTools() {
		if tool.Name() == "record_fact" {
			return
		}
	}
	t.Fatal("planner tool set has no record_fact; planner-only goals cannot be proven")
}
