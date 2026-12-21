package db

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

const rereadMetricSQLPath = "../scripts/sql/provenance-reread-metric.sql"

func dropSpace(s string) string { return strings.Join(strings.Fields(s), "") }

// The metric script copies the tool-name expression and the knowledge-tool list
// of the evidence guard, so the metric counts what the guard accepts. Both
// copies must stay byte-equal up to whitespace.
func TestRereadMetricSQLCopiesGuardExpressionAndToolList(t *testing.T) {
	raw, err := os.ReadFile(rereadMetricSQLPath)
	if err != nil {
		t.Fatal(err)
	}
	sql := dropSpace(string(raw))
	for name, want := range map[string]string{
		"tool-name expression": toolResultToolNamesSQL,
		"knowledge-tool list":  sqlTextArray(KnowledgeToolNames),
	} {
		if !strings.Contains(sql, dropSpace(want)) {
			t.Errorf("provenance-reread-metric.sql does not carry the guard's %s:\n%s", name, want)
		}
	}
}

// metricRereadIntents runs scripts/sql/provenance-reread-metric.sql for one
// exploration and returns its reread_intents column.
func metricRereadIntents(t *testing.T, d *DB, expID int64) int {
	t.Helper()
	raw, err := os.ReadFile(rereadMetricSQLPath)
	if err != nil {
		t.Fatal(err)
	}
	var keep []string
	for _, ln := range strings.Split(string(raw), "\n") {
		if !strings.HasPrefix(ln, `\`) {
			keep = append(keep, ln)
		}
	}
	q := strings.ReplaceAll(strings.Join(keep, "\n"), `:'exps'`, "'{"+strconv.FormatInt(expID, 10)+"}'")
	var id int64
	var intents, rereads, refused, echoes, firstRF, accept int
	if err := d.QueryRow(q).Scan(&id, &intents, &rereads, &refused, &echoes, &firstRF, &accept); err != nil {
		t.Fatal(err)
	}
	if id != expID {
		t.Fatalf("metric row for exploration %d, want %d", id, expID)
	}
	return rereads
}

// The metric and the guard attribute a wrapped tool_result to the same tools:
// a recorded line read again through an ExecuteExtraTool-wrapped tool counts as
// a re-read (metric) and as evidence (guard) only when NO "tool_name" value of
// the wrapper input, nested ones included, names a knowledge tool.
func TestRereadMetricAndGuardAgreeOnWrappedToolNamesPG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	const line = "FRAME_BYTES, FRAMES = 0x54, 8"
	cases := []struct {
		name  string
		input string
		want  bool
	}{
		{"scanner, nested Bash tool_name", `{"tool_name":"mcp__scanner__read_file","params":{"id":12,"tool_name":"Bash"}}`, true},
		{"scanner, nested Bash tool_name first", `{"params":{"tool_name":"Bash","id":12},"tool_name":"mcp__scanner__read_file"}`, true},
		{"node_detail, nested Bash tool_name first", `{"params":{"tool_name":"Bash","id":12},"tool_name":"node_detail"}`, false},
		{"scanner, nested node_detail tool_name last", `{"tool_name":"mcp__scanner__read_file","params":{"id":12,"tool_name":"mcp__artex__node_detail"}}`, false},
		{"scanner, invalid JSON after the name", `{"tool_name":"mcp__scanner__read_file","params":{"x":"\u0000`, true},
		{"list_facts, invalid JSON after the name", `{"tool_name":"list_facts","params":{"x":"\u0000`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			expID, err := d.CreateExploration("reread metric", "metric and guard agree")
			if err != nil {
				t.Fatal(err)
			}
			defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
			es := d.Exploration(expID)
			first, err := es.AddIntent(map[string]any{"summary": "read it"}, 1, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			fact, err := es.AddNode(KindFact, map[string]any{"evidence": line, "summary": "frame"}, 1, "confirmed", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := es.Link(first, "yields", fact); err != nil {
				t.Fatal(err)
			}
			second, err := es.AddIntent(map[string]any{"summary": "read it again"}, 1, nil, "planner")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := es.AppendActivity(Activity{NodeID: &second, Worker: "w", Kind: "tool_use", Tool: "ExecuteExtraTool", ToolUseID: "toolu_w", Detail: tc.input}); err != nil {
				t.Fatal(err)
			}
			id, err := es.AppendActivity(Activity{NodeID: &second, Worker: "w", Kind: "tool_result", Tool: "ExecuteExtraTool", ToolUseID: "toolu_w", Detail: "12: " + line + "\n"})
			if err != nil {
				t.Fatal(err)
			}
			guard, err := es.ActivityMatchesProvenance(id, false)
			if err != nil {
				t.Fatal(err)
			}
			wantRereads := 0
			if tc.want {
				wantRereads = 1
			}
			if got := metricRereadIntents(t, d, expID); got != wantRereads || guard != tc.want {
				t.Errorf("metric reread_intents=%d guard=%v, want %d and %v", got, guard, wantRereads, tc.want)
			}
		})
	}
}
