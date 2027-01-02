package db

import (
	"encoding/json"
	"fmt"
	"testing"
)

// The result of a tool that reads traces or the graph back holds text of agents:
// it corroborates no fact. The result of any other tool does, also when a trace
// repeats it later.
func TestReadBackToolResultsHoldNoObservationPG(t *testing.T) {
	d, _, _ := testSetup(t)
	t.Cleanup(func() { d.Close() })
	expID, err := d.CreateExploration("fact sources", "which tool results corroborate a fact")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM explorations WHERE id=$1`, expID) })
	es := d.Exploration(expID)
	intent, err := es.AddIntent(map[string]any{"summary": "read the banner"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	record := func(tool, inner, line string) int64 {
		t.Helper()
		activity := Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: tool, Summary: tool, Detail: line}
		if inner != "" {
			activity.Metadata, _ = json.Marshal(map[string]string{"inner_tool": inner})
		}
		id, err := es.AppendActivity(activity)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	check := func(name string, id int64, line string, want bool) {
		t.Helper()
		lines := []string{line}
		_, _, found, _, _, err := es.ToolResultActivityContainingEvidence(intent, lines, lines)
		if err != nil {
			t.Fatal(err)
		}
		matches, err := es.ActivityMatchesProvenance(id, false)
		if err != nil {
			t.Fatal(err)
		}
		holds, err := es.ToolResultContainsQuotedLines(id, lines)
		if err != nil {
			t.Fatal(err)
		}
		if found != want || matches != want || holds != want {
			t.Errorf("%s: found=%v matches=%v holds=%v, want %v", name, found, matches, holds, want)
		}
	}

	n := 0
	for _, tool := range []string{
		"get_worker_trace", "get_worker_output", "list_worker_traces", "search_all_worker_traces",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"node_detail", "get_task_node_detail", "graph_overview", "get_task_graph", "list_facts", "list_findings", "list_task_findings", "task_brief",
	} {
		for _, wrapped := range []bool{false, true} {
			n++
			line := fmt.Sprintf("service banner number %d reads ok", n)
			if wrapped {
				check("wrapped "+tool, record("ExecuteExtraTool", tool, line), line, false)
			} else {
				check(tool, record(tool, "", line), line, false)
			}
		}
	}
	for _, tool := range []string{"Bash", "py_exec", "RawHTTP", "WebFetch", "mcp__lab__scan"} {
		n += 2
		direct, wrapped := fmt.Sprintf("service banner number %d reads ok", n), fmt.Sprintf("service banner number %d reads ok", n+1)
		n++
		check(tool, record(tool, "", direct), direct, true)
		check("wrapped "+tool, record("ExecuteExtraTool", tool, wrapped), wrapped, true)
	}

	const banner = "220 mail.example.test ESMTP ready"
	seen := record("Bash", "", banner)
	record("get_worker_trace", "", banner)
	if id, _, ok, _, _, err := es.ToolResultActivityContainingEvidence(intent, []string{banner}, []string{banner}); err != nil || !ok || id != seen {
		t.Errorf("evidence = activity %d ok=%v (%v), want the Bash result %d", id, ok, err, seen)
	}
}
