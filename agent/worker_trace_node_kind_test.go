package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestWorkerTraceNonIntentNodeErrorMessage(t *testing.T) {
	worker := NewToolSet(nil, "work#2")
	for _, tc := range []struct {
		name  string
		kind  string
		want  string
		also  string
		hints bool
	}{
		{name: "fact", kind: db.KindFact, want: "node 123 is a fact, not an intent; pass an intent node id from task_brief", hints: true},
		{name: "finding", kind: db.KindFinding, want: "node 123 is a finding, not an intent; pass an intent node id from task_brief", also: "list_findings", hints: true},
		{name: "goal", kind: db.KindGoal, want: "node 123 is a goal, not an intent; pass an intent node id from task_brief", hints: true},
		{name: "empty kind", kind: "", want: "node 123 is not an intent; pass an intent node id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			msg := worker.workerIntentLookupError(123, &db.Node{ID: 123, Kind: tc.kind})
			if !strings.Contains(msg, tc.want) {
				t.Fatalf("message %q missing %q", msg, tc.want)
			}
			if tc.hints && (!strings.Contains(msg, "node_detail(123)") || !strings.Contains(msg, "task_brief")) {
				t.Fatalf("worker message %q does not point at task_brief/node_detail", msg)
			}
			if tc.also != "" && !strings.Contains(msg, tc.also) {
				t.Fatalf("message %q does not mention %q", msg, tc.also)
			}
			if tc.kind == "" && strings.Contains(msg, "is a ") {
				t.Fatalf("empty-kind message invented a node kind: %q", msg)
			}
			if strings.Contains(msg, "does not belong") {
				t.Fatalf("existing %s node still reads as an unknown node: %q", tc.kind, msg)
			}
		})
	}
}

func TestWorkerTraceNonIntentHintsRequireKnownCallerTools(t *testing.T) {
	fact := &db.Node{ID: 123, Kind: db.KindFact}
	finding := &db.Node{ID: 124, Kind: db.KindFinding}
	neutral := "node 123 is a fact, not an intent; pass an intent node id"
	// Cross-task get_task_worker_trace delegates through an orchestrator ToolSet;
	// auto/reporter callers do not have worker-only tools. Unknown toolsets must
	// never receive hints naming tools they may lack.
	for _, caller := range []string{"orchestrator", ""} {
		ts := NewToolSet(nil, caller)
		if got := ts.workerIntentLookupError(123, fact); got != neutral {
			t.Errorf("%q caller hint = %q, want neutral %q", caller, got, neutral)
		}
		gotFinding := ts.workerIntentLookupError(124, finding)
		if strings.Contains(gotFinding, "task_brief") || strings.Contains(gotFinding, "node_detail") || strings.Contains(gotFinding, "list_findings") {
			t.Errorf("%q caller finding hint names unavailable tools: %q", caller, gotFinding)
		}
	}
	for _, caller := range []string{"planner", "human"} {
		ts := NewToolSet(nil, caller)
		got := ts.workerIntentLookupError(123, fact)
		if !strings.Contains(got, "node_detail(123)") || strings.Contains(got, "task_brief") {
			t.Errorf("%q caller hint should name node_detail without task_brief: %q", caller, got)
		}
		gotFinding := ts.workerIntentLookupError(124, finding)
		if !strings.Contains(gotFinding, "node_detail(124)") || !strings.Contains(gotFinding, "list_findings") {
			t.Errorf("%q caller finding hint missing available tools: %q", caller, gotFinding)
		}
	}
	if got := NewToolSet(nil, "planner").workerIntentLookupError(123, &db.Node{ID: 123}); got != "node 123 is not an intent; pass an intent node id" && !strings.HasPrefix(got, "node 123 is not an intent; pass an intent node id") {
		t.Errorf("empty-kind planner hint = %q", got)
	}
}

func TestWorkerTraceUnknownNodeKeepsNotFoundError(t *testing.T) {
	const want = "intent_id does not belong to this task or its directly related tasks"
	for _, caller := range []string{"work#1", "orchestrator", "planner"} {
		if got := NewToolSet(nil, caller).workerIntentLookupError(987654, nil); got != want {
			t.Fatalf("%s unknown node error = %q, want unchanged %q", caller, got, want)
		}
	}
}

func TestWorkerTraceIntentNodeHasNoLookupError(t *testing.T) {
	if got := NewToolSet(nil, "work#1").workerIntentLookupError(42, &db.Node{ID: 42, Kind: db.KindIntent}); got != "" {
		t.Fatalf("intent node returned lookup error %q", got)
	}
}
