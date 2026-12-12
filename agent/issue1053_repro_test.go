package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Issue #1053. These tests drive the real record_fact and prove_goal handlers
// against the PostgreSQL fixtures the agent suite already uses (guardTaskStore).
// The fix labels a tool_output fact observed only when the server has tied every
// evidence line to a recorded tool_result of the intent and the caller left the
// confidence empty. The two cases in TestIssue1053FixObservedProvesGoal are RED
// on main (prove_goal refuses an unlabelled fact) and GREEN on the branch.

func i1053Intent(t *testing.T, s *db.ExplorationStore) int64 {
	t.Helper()
	return addGuardNode(t, s, db.KindIntent, map[string]any{"text": "probe a component"}, "running")
}

func i1053Goal(t *testing.T, s *db.ExplorationStore) int64 {
	t.Helper()
	return addGuardNode(t, s, db.KindGoal, map[string]any{"text": "confirm the component state"}, "open")
}

func i1053Result(t *testing.T, s *db.ExplorationStore, intent int64, detail string) {
	t.Helper()
	if _, err := s.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", Tool: "Bash", Detail: detail}); err != nil {
		t.Fatal(err)
	}
}

func i1053ToolUse(t *testing.T, s *db.ExplorationStore, intent int64, detail string) {
	t.Helper()
	if _, err := s.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_use", Tool: "Bash", Detail: detail}); err != nil {
		t.Fatal(err)
	}
}

func i1053Record(t *testing.T, tsx *ToolSet, input string) int64 {
	t.Helper()
	out := callGuardTool(t, tsx.recordFact(), input).Flatten()
	if !strings.HasPrefix(out, "fact recorded: ") {
		t.Fatalf("record_fact: %q", out)
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(out, "fact recorded: "), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func i1053Confidence(t *testing.T, s *db.ExplorationStore, id int64) (string, bool) {
	t.Helper()
	n, err := s.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: %v", id, err)
	}
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	c, ok := p["confidence"].(string)
	return c, ok
}

func i1053Prove(t *testing.T, tsx *ToolSet, goal, ev int64) bool {
	t.Helper()
	res := callGuardTool(t, tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(ev, 10)+`,"reason":"recorded output shows it"}`)
	return !res.IsError
}

// Fix behaviour: a verified tool_output fact with confidence omitted is stored
// observed and proves its goal. Single-line and multi-line (every line tied).
// An explicitly observed verified fact proves its goal on main too (sanity).
func TestIssue1053FixObservedProvesGoal(t *testing.T) {
	// single line, confidence omitted
	t.Run("single_line_omitted", func(t *testing.T) {
		s := guardTaskStore(t)
		intent := i1053Intent(t, s)
		const line = "probe-tool: component reachable on the configured port"
		i1053Result(t, s, intent, "ran the probe\n"+line)
		goal := i1053Goal(t, s)
		tsx := NewToolSet(s, "worker-1")
		tsx.SetOwnerNode(intent)
		id := i1053Record(t, tsx, `{"summary":"reachable","evidence":"`+line+`","source":"tool_output"}`)
		if c, ok := i1053Confidence(t, s, id); !ok || c != "observed" {
			t.Fatalf("confidence=%q present=%v, want observed", c, ok)
		}
		if !i1053Prove(t, tsx, goal, id) || nodeState(t, s, goal) != "met" {
			t.Fatalf("verified tool_output fact with omitted confidence did not prove the goal")
		}
	})
	// two lines, both in one tool_result, confidence omitted
	t.Run("multi_line_every_line_omitted", func(t *testing.T) {
		s := guardTaskStore(t)
		intent := i1053Intent(t, s)
		const l1 = "probe-tool: component reachable on the configured port"
		const l2 = "probe-tool: component build identifier is present"
		i1053Result(t, s, intent, "ran the probe\n"+l1+"\n"+l2)
		goal := i1053Goal(t, s)
		tsx := NewToolSet(s, "worker-1")
		tsx.SetOwnerNode(intent)
		id := i1053Record(t, tsx, `{"summary":"reachable, identified","evidence":"`+l1+`\n`+l2+`","source":"tool_output"}`)
		if c, ok := i1053Confidence(t, s, id); !ok || c != "observed" {
			t.Fatalf("confidence=%q present=%v, want observed", c, ok)
		}
		if !i1053Prove(t, tsx, goal, id) || nodeState(t, s, goal) != "met" {
			t.Fatalf("multi-line verified tool_output fact with omitted confidence did not prove the goal")
		}
	})
	// explicitly observed verified fact (passes on main too)
	t.Run("caller_set_observed", func(t *testing.T) {
		s := guardTaskStore(t)
		intent := i1053Intent(t, s)
		const line = "probe-tool: component reachable on the configured port"
		i1053Result(t, s, intent, "ran the probe\n"+line)
		goal := i1053Goal(t, s)
		tsx := NewToolSet(s, "worker-1")
		tsx.SetOwnerNode(intent)
		id := i1053Record(t, tsx, `{"summary":"reachable","evidence":"`+line+`","source":"tool_output","confidence":"observed"}`)
		if c, _ := i1053Confidence(t, s, id); c != "observed" {
			t.Fatalf("confidence=%q, want observed", c)
		}
		if !i1053Prove(t, tsx, goal, id) || nodeState(t, s, goal) != "met" {
			t.Fatalf("explicitly observed verified fact did not prove the goal")
		}
	})
}

// Do-not-upgrade guardrails (GREEN on main and branch): no observed label is
// written, and prove_goal keeps the goal open. A caller-set confidence survives.
func TestIssue1053DoNotUpgrade(t *testing.T) {
	const line = "probe-tool: component reachable on the configured port"
	const other = "probe-tool: component build identifier is present"

	cases := []struct {
		name     string
		fact     string
		withUse  bool // append a tool_use carrying the evidence (echoed input)
		noResult bool // append no tool_result
		wantConf string
	}{
		{name: "paraphrased_evidence", fact: `{"summary":"looked reachable","evidence":"a paraphrase that is not in any recorded output","source":"tool_output"}`, wantConf: ""},
		{name: "incomplete_multi_line", fact: `{"summary":"reachable, identified","evidence":"` + line + `\n` + other + `","source":"tool_output"}`, wantConf: ""}, // only l1 is in the tool_result
		{name: "echoed_tool_input", fact: `{"summary":"reachable","evidence":"` + line + `","source":"tool_output"}`, withUse: true, noResult: true, wantConf: ""},
		{name: "no_activity", fact: `{"summary":"reachable","evidence":"` + line + `","source":"tool_output"}`, noResult: true, wantConf: ""},
		{name: "inference_source", fact: `{"summary":"maybe reachable","evidence":"` + line + `"}`, wantConf: ""},
		{name: "target_response", fact: `{"summary":"target echoed it","evidence":"` + line + `","source":"target_response"}`, wantConf: ""},
		{name: "third_party_intel", fact: `{"summary":"a CVE db says so","evidence":"` + line + `","source":"third_party_intel"}`, wantConf: ""},
		{name: "operator_input", fact: `{"summary":"operator told me","evidence":"` + line + `","source":"operator_input"}`, wantConf: ""},
		{name: "caller_set_inferred", fact: `{"summary":"reachable, not exhaustive","evidence":"` + line + `","source":"tool_output","confidence":"inferred"}`, wantConf: "inferred"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s := guardTaskStore(t)
			intent := i1053Intent(t, s)
			if c.withUse {
				i1053ToolUse(t, s, intent, "echo marker\n"+line)
			}
			if !c.noResult {
				// incomplete_multi_line gets only the first line; the rest get both.
				if c.name == "incomplete_multi_line" {
					i1053Result(t, s, intent, "ran the probe\n"+line)
				} else {
					i1053Result(t, s, intent, "ran the probe\n"+line+"\n"+other)
				}
			}
			goal := i1053Goal(t, s)
			tsx := NewToolSet(s, "worker-1")
			tsx.SetOwnerNode(intent)
			id := i1053Record(t, tsx, c.fact)
			c0, ok := i1053Confidence(t, s, id)
			if c.wantConf == "" {
				if ok {
					t.Fatalf("%s: confidence=%q present, want absent (no server-side observed label)", c.name, c0)
				}
			} else if c0 != c.wantConf {
				t.Fatalf("%s: confidence=%q, want %q (caller value kept)", c.name, c0, c.wantConf)
			}
			if i1053Prove(t, tsx, goal, id) || nodeState(t, s, goal) == "met" {
				t.Fatalf("%s: prove_goal accepted the fact; it must stay refused", c.name)
			}
		})
	}
}
