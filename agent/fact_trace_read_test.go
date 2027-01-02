package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// A worker's own sentence stays its own sentence when a tool reads it back: the
// fact that quotes it is unverified and proves no goal. The output of the command
// itself still does, also after a trace has repeated it.
func TestFactQuotingATraceReadProvesNoGoal(t *testing.T) {
	const prose = "The cache answers every request with a stale copy."
	const output = "Age: 86399 and X-Cache: HIT from edge-7"
	for _, tool := range []string{"get_worker_trace", "get_worker_output", "search_all_worker_traces", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces"} {
		t.Run(tool, func(t *testing.T) {
			e := newEchoTestIntent(t)
			if _, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "worker-5", Kind: "text", Detail: prose}); err != nil {
				t.Fatal(err)
			}
			e.call(tool, map[string]string{"q": "cache"}, `{"steps":[{"kind":"text","detail":"`+prose+`"}]}`)
			payload, proved, refusal := e.fact(prose)
			if payload["provenance"] != factProvenanceUnverified || proved {
				t.Errorf("provenance = %v, goal proved = %v: %s", payload["provenance"], proved, refusal)
			}
			if note, _ := payload["provenance_note"].(string); !strings.Contains(note, "read back from worker traces") {
				t.Errorf("note = %q", note)
			}

			seen := e.call("Bash", map[string]string{"command": "curl -sI https://cache.example.test/"}, output)
			e.call(tool, map[string]string{"q": "Age"}, output)
			payload, proved, refusal = e.fact(output)
			if payload["provenance"] != factProvenanceRecorded || payload["provenance_activity_id"] != float64(seen) || !proved {
				t.Errorf("command output: provenance = %v of activity %v (want %d), goal proved = %v: %s", payload["provenance"], payload["provenance_activity_id"], seen, proved, refusal)
			}
		})
	}
}

// A fact stored with a trace read as its source does not prove a goal either.
func TestStoredFactTiedToATraceReadProvesNoGoal(t *testing.T) {
	const line = "The cache answers every request with a stale copy."
	e := newEchoTestIntent(t)
	for tool, want := range map[string]bool{"get_worker_trace": false, "Bash": true} {
		fact := addGuardNode(t, e.s, db.KindFact, map[string]any{
			"summary": "cache", "evidence": line, "confidence": "observed", "source": factSourceToolOutput,
			"provenance": factProvenanceRecorded, "provenance_activity_id": e.call(tool, map[string]string{"q": "cache"}, line),
		}, "confirmed")
		node, err := e.s.GetNode(fact)
		if err != nil {
			t.Fatal(err)
		}
		if refusal, _ := e.tsx.validateGoalEvidenceNode(t.Context(), 1, node); (refusal == "") != want {
			t.Errorf("fact tied to a %s result: refusal %q, want accepted = %v", tool, refusal, want)
		}
	}
}
