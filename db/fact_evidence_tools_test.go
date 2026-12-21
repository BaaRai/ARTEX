package db

import (
	"encoding/json"
	"testing"
)

// The evidence lookups ignore the results of ARTEX's own knowledge tools, name
// them by their own row or, for ExecuteExtraTool, by the inner tool of the
// matching tool_use, and keep every other tool's result.
func TestEvidenceLookupsIgnoreKnowledgeToolResultsPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("knowledge tool evidence", "knowledge tool results are not evidence")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)
	intent, err := es.AddIntent(map[string]any{"summary": "read the frame layout"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	const line = "FRAME_BYTES, FRAMES = 0x54, 8"
	n := 0
	var callMeta func(tool, input, output, meta string) int64
	call := func(tool, input, output string) int64 {
		t.Helper()
		return callMeta(tool, input, output, "")
	}
	callMeta = func(tool, input, output, meta string) int64 {
		t.Helper()
		n++
		use := "toolu_" + string(rune('a'+n))
		if _, err := es.AppendActivity(Activity{NodeID: &intent, Worker: "w", Kind: "tool_use", Tool: tool, ToolUseID: use, Detail: input}); err != nil {
			t.Fatal(err)
		}
		var md json.RawMessage
		if meta != "" {
			md = json.RawMessage(meta)
		}
		id, err := es.AppendActivity(Activity{NodeID: &intent, Worker: "w", Kind: "tool_result", Tool: tool, ToolUseID: use, Detail: output, Metadata: md})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	wrap := func(inner string) string {
		b, _ := json.Marshal(map[string]any{"tool_name": inner, "params": map[string]any{}})
		return string(b)
	}

	cases := []struct {
		name string
		tool string
		in   string
		want bool
		// recall marks the row metadata.source = loci_recall
		recall bool
	}{
		{"node_detail", "node_detail", `{"id":7}`, false, false},
		{"record_fact", "record_fact", `{}`, false, false},
		{"prove_goal", "prove_goal", `{}`, false, false},
		{"ExecuteExtraTool running list_facts", "ExecuteExtraTool", wrap("list_facts"), false, false},
		{"ExecuteExtraTool running an MCP-prefixed node_detail", "ExecuteExtraTool", wrap("mcp__artex__node_detail"), false, false},
		{"Bash", "Bash", `{"command":"cat f"}`, true, false},
		{"MCP recall tool marked loci_recall", "mcp__loci__investigation_search", `{}`, false, true},
		{"MCP recall tool, unmarked", "mcp__loci__investigation_search", `{}`, true, false},
		{"ExecuteExtraTool running a scanner", "ExecuteExtraTool", wrap("mcp__scanner__read"), true, false},
		{"ExecuteExtraTool naming no inner tool", "ExecuteExtraTool", `{"params":{}}`, true, false},
		{"ghidra_strings", "ghidra_strings", `{}`, true, false},
	}
	for _, tc := range cases {
		meta := ""
		if tc.recall {
			meta = `{"source":"loci_recall"}`
		}
		id := callMeta(tc.tool, tc.in, "saved: "+line+"\n", meta)
		got, err := es.ActivityMatchesProvenance(id, false)
		if err != nil {
			t.Fatal(err)
		}
		cite, err := es.ToolResultContainsQuotedLines(id, []string{line})
		if err != nil {
			t.Fatal(err)
		}
		if got != tc.want || cite != tc.want {
			t.Errorf("%s: ActivityMatchesProvenance=%v ToolResultContainsQuotedLines=%v, want %v", tc.name, got, cite, tc.want)
		}
	}

	// Lookup by evidence: the newest result is node_detail's; the answer is the
	// newest observed one, the ghidra_strings result recorded just before it.
	last := call("node_detail", `{"id":7}`, "saved: "+line+"\n")
	id, _, ok, echoed, incomplete, err := es.ToolResultActivityContainingEvidence(intent, []string{line}, []string{line})
	if err != nil {
		t.Fatal(err)
	}
	if !ok || echoed || incomplete || id == last {
		t.Errorf("lookup = id %d ok=%v echoed=%v incomplete=%v, want an observed result other than node_detail's %d", id, ok, echoed, incomplete, last)
	}
	var newestObserved int64
	if err := d.QueryRow(`SELECT max(id) FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND tool IN ('Bash','ExecuteExtraTool','ghidra_strings') AND detail LIKE '%'||$2||'%'`, expID, line).Scan(&newestObserved); err != nil {
		t.Fatal(err)
	}
	if id != newestObserved {
		t.Errorf("lookup id = %d, want the newest observed result %d", id, newestObserved)
	}
}
