package agent

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// recordFactItem calls the record_fact tool with one item in the published
// {"facts":[...]} shape and returns the new fact id and its stored payload.
func (e *echoTestIntent) recordFactItem(item map[string]any) (int64, map[string]any) {
	e.t.Helper()
	in, _ := json.Marshal(map[string]any{"facts": []any{item}})
	res := callGuardTool(e.t, e.tsx.recordFact(), string(in))
	var out struct {
		IDs []int64 `json:"ids"`
	}
	if res.IsError || json.Unmarshal([]byte(res.Flatten()), &out) != nil || len(out.IDs) != 1 || out.IDs[0] <= 0 {
		e.t.Fatalf("record_fact: IsError=%v %q", res.IsError, res.Flatten())
	}
	n, err := e.s.GetNode(out.IDs[0])
	if err != nil || n == nil {
		e.t.Fatalf("node %d: %v", out.IDs[0], err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		e.t.Fatal(err)
	}
	return out.IDs[0], p
}

// proveFreshGoal calls the prove_goal tool for a new open goal with evidence id.
func (e *echoTestIntent) proveFreshGoal(id int64) (proved bool, out string) {
	e.t.Helper()
	goal := addGuardNode(e.t, e.s, db.KindGoal, map[string]any{"text": "identify the host kernel"}, "open")
	res := callGuardTool(e.t, e.tsx.proveGoal(), `{"goal_id":`+strconv.FormatInt(goal, 10)+`,"evidence_id":`+strconv.FormatInt(id, 10)+`,"reason":"x"}`)
	met := nodeState(e.t, e.s, goal) == "met"
	if res.IsError == met {
		e.t.Fatalf("prove_goal: IsError=%v but goal met=%v: %q", res.IsError, met, res.Flatten())
	}
	return met, res.Flatten()
}

// record_fact (PG) stores confidence "observed" when the caller left it empty
// and the stored fact is a tool_output fact the server tied to a recorded
// tool_result, so prove_goal accepts it (#1053). A caller-set confidence is
// stored as given, and no other fact gains a label: unverified ties, inference,
// target_response, third_party_intel and operator_input facts keep no
// confidence and stay refused.
func TestRecordFactObservedFromVerifiedTie(t *testing.T) {
	const uname = "Linux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"
	const operatorMsg = "the maintenance window starts at 02:00 UTC"
	realOutput := func(e *echoTestIntent) int64 {
		return e.call("Bash", map[string]string{"command": "uname -a"}, uname+"\n")
	}
	echoedInput := func(e *echoTestIntent) int64 {
		e.call("Bash", map[string]string{"command": "echo '" + uname + "'"}, uname+"\n")
		return 0
	}
	operatorTurn := func(e *echoTestIntent) int64 {
		id, err := e.s.AppendActivity(db.Activity{NodeID: &e.intent, Worker: "user", Kind: "user", Detail: operatorMsg})
		if err != nil {
			e.t.Fatal(err)
		}
		return id
	}
	const absent = "<absent>"
	rows := []struct {
		name    string
		setup   func(e *echoTestIntent) int64 // returns the activity the fact must be tied to, 0 for none
		item    map[string]any
		source  string
		prov    string
		conf    string // stored confidence, absent when the key must not exist
		proved  bool
		refusal string // part of the prove_goal refusal when proved is false
	}{
		// Case 1: omitted confidence on a verified tool_output tie.
		{"omitted confidence", realOutput, map[string]any{"evidence": uname, "source": "tool_output"},
			"tool_output", factProvenanceRecorded, "observed", true, ""},
		{"empty confidence", realOutput, map[string]any{"evidence": uname, "source": "tool_output", "confidence": ""},
			"tool_output", factProvenanceRecorded, "observed", true, ""},
		{"blank confidence", realOutput, map[string]any{"evidence": uname, "source": "tool_output", "confidence": "   "},
			"tool_output", factProvenanceRecorded, "observed", true, ""},
		{"source in another case", realOutput, map[string]any{"evidence": uname, "source": " Tool_Output "},
			"tool_output", factProvenanceRecorded, "observed", true, ""},

		// Case 2a: the tie is not verified, the fact is relabelled to inference.
		{"paraphrased evidence", realOutput, map[string]any{"evidence": "the kernel looked like a Kali 6.12 build", "source": "tool_output"},
			"inference", factProvenanceUnverified, absent, false, "is unverified"},
		{"echoed tool input", echoedInput, map[string]any{"evidence": uname, "source": "tool_output"},
			"inference", factProvenanceUnverified, absent, false, "is unverified"},
		{"evidence line not in the result", realOutput, map[string]any{"evidence": uname + "\nso the host is an attack box", "source": "tool_output"},
			"inference", factProvenanceUnverified, absent, false, "is unverified"},
		{"no recorded activity", func(*echoTestIntent) int64 { return 0 }, map[string]any{"evidence": uname, "source": "tool_output"},
			"inference", factProvenanceUnverified, absent, false, "is unverified"},

		// Case 2b: inference quoting real output.
		{"inference quoting real output", realOutput, map[string]any{"evidence": uname},
			"inference", factProvenanceUnverified, absent, false, "is unverified"},

		// Case 2c: content from the target, third parties or the operator.
		{"target_response quoting real output", realOutput, map[string]any{"evidence": uname, "source": "target_response"},
			"target_response", factProvenanceRecorded, absent, false, `confidence "none"`},
		{"third_party_intel quoting real output", realOutput, map[string]any{"evidence": uname, "source": "third_party_intel"},
			"third_party_intel", factProvenanceUnverified, absent, false, "is unverified"},
		{"operator_input with a verified operator tie", operatorTurn, map[string]any{"summary": operatorMsg, "evidence": operatorMsg, "source": "operator_input"},
			"operator_input", factProvenanceOperator, absent, false, `confidence "none"`},

		// Case 2d: a caller-set confidence is stored as given.
		{"caller inferred", realOutput, map[string]any{"evidence": uname, "source": "tool_output", "confidence": "inferred"},
			"tool_output", factProvenanceRecorded, "inferred", false, `confidence "inferred"`},
		{"caller low", realOutput, map[string]any{"evidence": uname, "source": "tool_output", "confidence": "low"},
			"tool_output", factProvenanceRecorded, "low", false, `confidence "low"`},
		{"caller Observed", realOutput, map[string]any{"evidence": uname, "source": "tool_output", "confidence": "Observed"},
			"tool_output", factProvenanceRecorded, "Observed", true, ""},
		{"caller observed with spaces", realOutput, map[string]any{"evidence": uname, "source": "tool_output", "confidence": " observed "},
			"tool_output", factProvenanceRecorded, "observed", true, ""},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			e := newEchoTestIntent(t)
			tie := tc.setup(e)
			item := map[string]any{"summary": "the host runs a Kali 6.12 kernel"}
			for k, v := range tc.item {
				item[k] = v
			}
			id, p := e.recordFactItem(item)
			conf, hasConf := p["confidence"]
			if !hasConf {
				conf = absent
			}
			if p["source"] != tc.source || p["provenance"] != tc.prov || conf != tc.conf {
				t.Errorf("stored source=%v provenance=%v confidence=%v, want %s/%s/%s (payload %v)", p["source"], p["provenance"], conf, tc.source, tc.prov, tc.conf, p)
			}
			if tc.prov != factProvenanceUnverified {
				if got, _ := p["provenance_activity_id"].(float64); tie <= 0 || int64(got) != tie {
					t.Errorf("provenance_activity_id=%v, want %d", p["provenance_activity_id"], tie)
				}
			}
			proved, out := e.proveFreshGoal(id)
			if proved != tc.proved {
				t.Fatalf("prove_goal proved=%v, want %v: %q", proved, tc.proved, out)
			}
			if !tc.proved && !strings.Contains(out, tc.refusal) {
				t.Errorf("prove_goal refusal %q does not contain %q", out, tc.refusal)
			}
		})
	}
}

// The label written for a verified tie is in the stored payload, so the views
// that read payload confidence show it: the graph_overview recent_facts entry,
// the expand_digest member entry and the digest compressor input (#1053).
func TestRecordFactObservedFromVerifiedTieInViews(t *testing.T) {
	const uname = "Linux kali 6.12.0-kali1-amd64 #1 SMP x86_64 GNU/Linux"
	e := newEchoTestIntent(t)
	e.call("Bash", map[string]string{"command": "uname -a"}, uname+"\n")
	id, p := e.recordFactItem(map[string]any{"summary": "the host runs a Kali 6.12 kernel", "evidence": uname, "source": "tool_output"})
	if p["confidence"] != "observed" {
		t.Fatalf("stored confidence=%v, want observed", p["confidence"])
	}

	planner := NewToolSet(e.s, "planner")
	found := false
	for _, m := range planner.graphOverviewData()["recent_facts"].([]map[string]any) {
		if m["id"] == id {
			found = true
			if m["confidence"] != "observed" {
				t.Errorf("recent_facts confidence=%v, want observed: %#v", m["confidence"], m)
			}
		}
	}
	if !found {
		t.Fatalf("fact %d not in recent_facts", id)
	}
	if m := planner.digestMemberEntry(e.s, id); m["confidence"] != "observed" {
		t.Errorf("digest member confidence=%v, want observed: %#v", m["confidence"], m)
	}
	g, nodeByID, err := loadColdGraph(e.s)
	if err != nil {
		t.Fatal(err)
	}
	if in := buildCompressionInput(g, block{Members: []int64{id}}, nodeByID); !strings.Contains(in, "(confidence=observed, source=tool_output, origin=worker-5)") {
		t.Errorf("digest input: %q", in)
	}
}
