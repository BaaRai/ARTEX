package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func branchIntent(id, hypothesis int64, at time.Time) *db.Node {
	p := map[string]any{"summary": "probe"}
	if hypothesis > 0 {
		p["hypothesis_id"] = hypothesis
	}
	raw, _ := json.Marshal(p)
	return &db.Node{ID: id, Kind: db.KindIntent, Payload: raw, CreatedAt: at}
}

func branchHypothesis(id int64, payload string) *db.Node {
	return &db.Node{ID: id, Kind: db.KindFact, State: "confirmed", Payload: json.RawMessage(`{"subtype":"hypothesis",` + payload + `}`)}
}

func TestSpentBranches(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	login, sqli := db.PuctPath{Host: "app.test", Route: "/login"}, db.PuctPath{Host: "app.test", Route: "/login", Leaf: "|sqli|"}
	host := db.PuctPath{Host: "app.test"}
	type run struct {
		hypothesis int64
		path       db.PuctPath
		turns      int
		gained     bool
	}
	hyps := []*db.Node{
		branchHypothesis(100, `"status":"open","hypothesis":"the filter can be passed"`),
		branchHypothesis(101, `"status":"closed","hypothesis":"settled","close_reason":"no"`),
		branchHypothesis(102, `"status":"open","hypothesis":"again","reopened_at":"2026-12-31T11:58:30Z"`),
	}
	for name, tc := range map[string]struct {
		runs   []run // newest first, one minute apart
		budget int
		want   []SpentBranch
	}{
		"nothing ran":   {nil, 60, nil},
		"at the budget": {[]run{{path: login, turns: 40}, {path: login, turns: 20}}, 60, nil},
		"above it, on one host": {[]run{{path: login, turns: 40}, {path: login, turns: 21}}, 60,
			[]SpentBranch{{Branch: Branch{Path: login}, Turns: 61, Intents: []int64{1, 2}}}},
		"switched off":             {[]run{{path: login, turns: 900}}, 0, nil},
		"two ideas on one route":   {[]run{{path: login, turns: 50}, {path: sqli, turns: 50}}, 60, nil},
		"a host is not one idea":   {[]run{{path: host, turns: 500}}, 60, nil},
		"an unknown place neither": {[]run{{turns: 500}}, 60, nil},
		"a gain starts again":      {[]run{{path: login, turns: 30}, {path: login, turns: 20, gained: true}, {path: login, turns: 400}}, 60, nil},
		"turns after a gain count": {[]run{{path: login, turns: 30}, {path: login, turns: 40, gained: true}, {path: login, turns: 400}}, 60,
			[]SpentBranch{{Branch: Branch{Path: login}, Turns: 70, Intents: []int64{1, 2}}}},
		"a hypothesis over several routes": {[]run{{100, login, 40, false}, {path: login, turns: 10}, {100, host, 40, false}}, 60,
			[]SpentBranch{{Branch: Branch{Hypothesis: 100}, Text: "the filter can be passed", Turns: 80, Intents: []int64{1, 3}}}},
		"a closed hypothesis":    {[]run{{101, login, 400, false}}, 60, nil},
		"before it was reopened": {[]run{{102, login, 50, false}, {102, login, 5, false}, {102, login, 400, false}}, 60, nil},
		"after it was reopened":  {[]run{{102, login, 61, false}}, 60, []SpentBranch{{Branch: Branch{Hypothesis: 102}, Text: "again", Turns: 61, Intents: []int64{1}}}},
		"the largest first, idle ended": {[]run{{path: login}, {path: login, turns: 61}, {path: sqli, turns: 90}}, 60,
			[]SpentBranch{{Branch: Branch{Path: sqli}, Turns: 90, Intents: []int64{3}}, {Branch: Branch{Path: login}, Turns: 61, Intents: []int64{2}}}},
	} {
		var runs []db.IntentTurns
		var paths []db.PuctPath
		for i, r := range tc.runs {
			runs = append(runs, db.IntentTurns{Intent: branchIntent(int64(i+1), r.hypothesis, at.Add(-time.Duration(i)*time.Minute)), Turns: r.turns, Gained: r.gained})
			paths = append(paths, r.path)
		}
		if got := SpentBranches(runs, paths, hyps, tc.budget); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, want %+v", name, got, tc.want)
		}
	}

	spent := []SpentBranch{{Branch: Branch{Hypothesis: 100}, Turns: 61}, {Branch: Branch{Path: login}, Turns: 125}, {Branch: Branch{Path: sqli}, Turns: 9000}}
	for want, in := range map[int]struct {
		hypothesis int64
		path       db.PuctPath
	}{1: {100, login}, 2: {0, login}, 4: {0, sqli}, 0: {0, host}} {
		if got := BranchCuts(spent, branchIntent(9, in.hypothesis, at), in.path, 60); got != want {
			t.Errorf("%+v: %d cuts, want %d", in, got, want)
		}
	}
}

func TestVerifyBudgetTurns(t *testing.T) {
	for env, want := range map[string]int{"": 60, "0": 0, "25": 25, "10000": 10000, "10001": 60, "-1": 60, "many": 60} {
		t.Setenv("ARTEX_VERIFY_BUDGET_TURNS", env)
		if got := VerifyBudgetTurns(); got != want {
			t.Errorf("%q: %d, want %d", env, got, want)
		}
	}
}

// The planner reads the signal in both views, inside the data envelope and with a bounded
// size. A worker does not see it, and a task without such a branch gets not one byte more.
func TestPlannerSeesSpentBranches(t *testing.T) {
	t.Parallel()
	quiet := map[string]any{"task": "x"}
	addHostSignals(context.Background(), quiet)
	addHostSignals(WithHostSignals(context.Background(), HostSignals{}), quiet)
	if len(quiet) != 1 {
		t.Fatalf("a signal without a reason: %v", quiet)
	}

	var spent []SpentBranch
	for i := range 9 {
		spent = append(spent, SpentBranch{
			Branch: Branch{Hypothesis: int64(100 + i), Path: db.PuctPath{Host: "app.test\"}\n", Route: "/" + strings.Repeat("r", 400), Leaf: "|sqli|"}},
			Text:   "long text " + strings.Repeat("h", 400), Turns: 90, Intents: []int64{1, 2, 3, 4, 5, 6, 7},
		})
	}
	overview := map[string]any{"task": "x"}
	addHostSignals(WithHostSignals(context.Background(), HostSignals{Spent: spent}), overview)
	raw, err := json.Marshal(overview["verify_budget"])
	if err != nil || len(raw) > 2000 {
		t.Fatalf("the signal has %d bytes, %v", len(raw), err)
	}
	branches := overview["verify_budget"].(map[string]any)["branches"].([]map[string]any)
	if b := branches[0]; len(branches) != verifyBudgetShown || b["hypothesis_id"] != int64(100) || b["host"] != "app.test" || b["vector"] != "|sqli|" ||
		b["turns"] != 90 || len(b["intents"].([]int64)) != verifyBudgetIntents {
		t.Fatalf("branches = %v", branches)
	}
	for _, compact := range []bool{false, true} {
		data := overview
		if compact {
			data = compactPlannerControlOverview(overview)
		}
		env := newDataEnvelope()
		inside, outside := splitFrames(t, plannerSituationalWithMode(nil, triggerLookup{}, data, env, compact), env.nonce)
		if !strings.Contains(inside, verifyBudgetNote) || !strings.Contains(inside, "long text") || strings.Contains(outside, "long text") {
			t.Errorf("compact=%v: the signal is not in its frame", compact)
		}
	}
	if out := renderWorkerGraphOverview(overview, newDataEnvelope()); strings.Contains(out, "verify_budget") || strings.Contains(out, "long text") {
		t.Error("a worker reads the budget of the planner")
	}
}

// An intent keeps the hypothesis it was added for, and reopening one marks the time.
func TestIntentKeepsItsHypothesis(t *testing.T) {
	_, s, _ := progressFixture(t, &progressProbeProvider{})
	tsx := NewToolSet(s, "planner")
	call := func(tool actool.CoreTool, input string) {
		t.Helper()
		if res, err := tool.Call(t.Context(), json.RawMessage(input), nil); err != nil || res.IsError {
			t.Fatalf("%s: %s, %v", input, res.Flatten(), err)
		}
	}
	call(tsx.upsertHypothesis(), `{"hypothesis":"the token is signed with a weak key"}`)
	hyps, err := s.FactsBySubtype(db.FactSubtypeHypothesis)
	if err != nil || len(hyps) != 1 {
		t.Fatalf("hypotheses %v, %v", hyps, err)
	}
	id := hyps[0].ID
	call(tsx.addIntent(), fmt.Sprintf(`{"summary":"check the signature of the token","hypothesis_id":%d}`, id))
	ready, err := s.ReadyFrontier(5)
	if err != nil || len(ready) != 1 {
		t.Fatalf("ready %v, %v", ready, err)
	}
	if got, ok := intentBranch(ready[0], db.PuctPath{Host: "app.test", Route: "/x"}); !ok || got != (Branch{Hypothesis: id}) {
		t.Fatalf("branch %+v, %v", got, ok)
	}

	reopened := func() string {
		t.Helper()
		n, err := s.GetNode(id)
		if err != nil {
			t.Fatal(err)
		}
		p, _ := isHypothesisNode(n)
		return p.Status + " " + p.ReopenedAt
	}
	call(tsx.upsertHypothesis(), fmt.Sprintf(`{"id":%d,"hypothesis":"the token is signed with a short key"}`, id))
	if got := reopened(); got != "open " {
		t.Fatalf("an edit counts as reopened: %q", got)
	}
	for _, reopen := range []func(){
		func() {
			call(tsx.upsertHypothesis(), fmt.Sprintf(`{"id":%d,"status":"open","new_evidence":"a key was found","reopen_reason":"it changes the odds"}`, id))
		},
		func() {
			call(tsx.addIntent(), fmt.Sprintf(`{"summary":"sign a token with the key that was found","hypothesis_id":%d,"new_evidence":"another key","reopen_reason":"it fits"}`, id))
		},
	} {
		call(tsx.upsertHypothesis(), fmt.Sprintf(`{"id":%d,"status":"closed","close_reason":"no weak key"}`, id))
		reopen()
		status, at, _ := strings.Cut(reopened(), " ")
		if when, err := time.Parse(time.RFC3339, at); status != "open" || err != nil || time.Since(when) > time.Minute {
			t.Fatalf("reopened: %q %q", status, at)
		}
	}
}
