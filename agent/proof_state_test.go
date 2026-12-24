package agent

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestCompactNodeSaysWhatIsProven(t *testing.T) {
	for name, c := range map[string]struct {
		kind, payload string
		want          map[string]any
	}{
		"hypothesis": {db.KindFact, `{"subtype":"hypothesis","status":"open","hypothesis":"the export route takes any id"}`,
			map[string]any{"subtype": "hypothesis", "state": "open", "summary": "the export route takes any id"}},
		"closed hypothesis": {db.KindFact, `{"subtype":"hypothesis","status":"closed","hypothesis":"h","close_reason":"negative_sweep"}`,
			map[string]any{"subtype": "hypothesis", "state": "closed", "summary": "h", "close_reason": "negative_sweep"}},
		"required capability": {db.KindFact, `{"subtype":"capability","status":"required","holder":"admin","verb":"act_as_admin","object":"/admin","confidence":"inferred"}`,
			map[string]any{"subtype": "capability", "state": "required", "summary": "admin act_as_admin /admin", "verified": false}},
		"inferred fact": {db.KindFact, `{"summary":"s","confidence":"inferred"}`,
			map[string]any{"state": "confirmed", "summary": "s", "confidence": "inferred"}},
		"plain fact": {db.KindFact, `{"summary":"s","status":"x"}`,
			map[string]any{"state": "confirmed", "summary": "s"}},
		"rejected finding": {db.KindFinding, `{"summary":"s","status":"false_positive"}`,
			map[string]any{"state": "confirmed", "summary": "s", "status": "false_positive"}},
		"finding": {db.KindFinding, `{"summary":"s"}`,
			map[string]any{"state": "confirmed", "summary": "s"}},
	} {
		c.want["id"] = int64(7)
		got := compactNode(&db.Node{ID: 7, Kind: c.kind, State: "confirmed", Payload: json.RawMessage(c.payload)})
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// Claims with a recorded exchange come first, whichever worker is the newest,
// and one that a later exchange backs is not shown as unproven.
func TestUnprovenClaimsComeLast(t *testing.T) {
	project := func(debriefs ...*Debrief) (out []string) {
		t.Helper()
		var intents []*db.Node
		for i := range debriefs {
			intents = append(intents, makeProjectionIntentNode(t, int64(10+i), "done", "Probe api.alpha.test", nil, false))
		}
		claims, _ := projectPriorHostDebriefs(intents, 99, []string{"api.alpha.test"}, nil, nil,
			NewToolSet(nil, "worker").extractIntentHostsFromNode, func(id int64) *Debrief { return debriefs[id-10] })
		for _, c := range claims {
			if (c.Unproven != "") != (len(c.ExchangeIDs) == 0) {
				t.Errorf("claim %+v", c)
			}
			out = append(out, c.Claim)
		}
		return out
	}
	said := func(names ...string) *Debrief {
		d := &Debrief{}
		for _, n := range names {
			d.FalsifiedClaims = append(d.FalsifiedClaims, DebriefClaim{Claim: n})
		}
		return d
	}
	seen := func(names ...string) *Debrief {
		d := said(names...)
		for i := range d.FalsifiedClaims {
			d.FalsifiedClaims[i].ExchangeIDs = []string{"1700000000-0001"}
		}
		return d
	}
	if got := project(said("a", "b", "c", "d", "e", "f", "g"), seen("p", "B"), said("a", "h")); !slices.Equal(got, []string{"p", "B", "a", "c", "d", "e"}) {
		t.Errorf("claims %v", got)
	}
	if got := project(said("a"), seen("p", "q", "r", "s", "t", "u", "v")); !slices.Equal(got, []string{"p", "q", "r", "s", "t", "u"}) {
		t.Errorf("claims %v", got)
	}
}

func TestProofRejected(t *testing.T) {
	rejected := map[int64]bool{1: true, 2: true}
	for name, c := range map[string]struct {
		cap  capabilityPayload
		want bool
	}{
		"only proof":         {capabilityPayload{Status: "held", ProvingIDs: []int64{1}}, true},
		"both proofs":        {capabilityPayload{Status: "held", ProvingIDs: []int64{1, 2}}, true},
		"another proof":      {capabilityPayload{Status: "held", ProvingIDs: []int64{1, 3}}, false},
		"traffic of its own": {capabilityPayload{Status: "held", ProvingIDs: []int64{1}, TrafficRefs: []string{"x"}}, false},
		"no proof given":     {capabilityPayload{Status: "held"}, false},
		"required":           {capabilityPayload{Status: "required", ProvingIDs: []int64{1}}, false},
	} {
		if got := c.cap.proofRejected(rejected); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// Triage rejects the finding a capability rests on: the power is gone from every
// view that plans with it, can be proven again, and comes back with the finding.
func TestCapabilityFollowsItsFinding(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("proof state", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	s := d.Exploration(task.ExplorationID)
	worker, planner := NewToolSet(s, "worker-1"), NewToolSet(s, "planner")
	worker.SetTaskID(task.ID)
	report := func(url string) db.RecordedFinding {
		t.Helper()
		res := callGuardTool(t, worker.addFinding(), fmt.Sprintf(`{"vulnclass":"path traversal","name":"file read through %s","severity":"high","summary":"GET %s returns passwd",
			"counterevidence":"compared with a missing file","grants":[{"verb":"read_file","object":"%s"}]}`, url, url, url))
		var out db.RecordedFinding
		if _, raw, ok := strings.Cut(res.Flatten(), "\n"); !ok || json.Unmarshal([]byte(raw), &out) != nil || out.FindingID == 0 {
			t.Fatal(res.Flatten())
		}
		return out
	}
	triage := func(id int64, status string) {
		t.Helper()
		if _, err := d.SetFindingStatus(id, status); err != nil {
			t.Fatal(err)
		}
	}
	callGuardTool(t, planner.recordCapability(), `{"status":"required","holder":"admin","verb":"act_as_admin","object":"https://a.test/admin","evidence":"the goal","confidence":"observed"}`)
	first := report("https://a.test/download")
	intent, err := s.AddIntent(map[string]any{"summary": "Probe https://a.test/admin"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	held := func(want int, when string) { // paths start at the verified entry of the first report
		t.Helper()
		first, _ := s.GetNode(first.NodeID)
		wantPath := findingPayloadStatus(first) != db.FindingFalsePositive
		capsHeld, _, _ := planner.capabilityOverview()
		node, _ := s.GetNode(intent)
		projected := worker.buildWorkerIntentProjection(t.Context(), node).HeldCapabilities
		window, _ := s.ListByKind(db.KindFact, 100)
		older := 0
		for _, n := range planner.withOlderCapabilities(window[:1]) {
			if c, ok := isCapabilityNode(n); ok && c.Status == "held" {
				older++
			}
		}
		paths := strings.Count(string(mustJSON(planner.graphOverviewData()["unlocked_chains"])), `"capability_path`)
		if len(capsHeld) != want || len(projected) != want || older != want || (paths > 0) != wantPath {
			t.Errorf("%s: %d held in the overview, %d for a worker, %d behind the window, %d paths, want %d and a path: %v", when, len(capsHeld), len(projected), older, paths, want, wantPath)
		}
	}
	held(1, "after the report")
	triage(first.FindingID, db.FindingDuplicate)
	held(1, "as a duplicate")
	triage(first.FindingID, db.FindingFalsePositive)
	held(0, "as a false positive")

	for _, tc := range []struct{ parent, want string }{{fmt.Sprint(first.NodeID), "marked false_positive"}, {"", ""}} {
		_, err := planner.addOneIntent(intentItem{Summary: "Read the signing key through /download" + tc.parent, ParentIDs: rawIDs(tc.parent)})
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("parent %q: %v", tc.parent, err)
		}
	}
	// The same power proven another way is a new entry, not "already held".
	fact := callGuardTool(t, worker.recordFact(), `{"summary":"https://a.test/export reads any file","confidence":"observed","source":"tool_output","grants":[{"verb":"read_file","object":"https://a.test/download"}]}`)
	if fact.IsError || strings.Contains(fact.Flatten(), "already_held") {
		t.Fatal(fact.Flatten())
	}
	held(1, "proven again")
	triage(first.FindingID, db.FindingConfirmed)
	held(2, "with the finding taken back")

	// The planner can record it again too.
	second := report("https://b.test/download")
	held(3, "after the second report")
	triage(second.FindingID, db.FindingFalsePositive)
	held(2, "without the second finding")
	res := callGuardTool(t, planner.recordCapability(), `{"status":"held","holder":"attacker","verb":"read_file","object":"https://b.test/download","evidence":"seen","confidence":"observed"}`)
	if res.IsError {
		t.Fatal(res.Flatten())
	}
	held(3, "recorded by the planner")
}

func rawIDs(id string) []json.RawMessage {
	if id == "" {
		return nil
	}
	return []json.RawMessage{json.RawMessage(id)}
}
