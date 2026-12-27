package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/traffic"
)

func TestBranchAngle(t *testing.T) {
	intent := func(origin, payload string) *db.Node {
		return &db.Node{ID: 5, Kind: db.KindIntent, Origin: origin, Payload: json.RawMessage(payload)}
	}
	seen := map[string]bool{}
	for branch, tools := range map[string][]string{
		"A": {"RawHTTP", "waf_differential", batchProbeTool, verifyTimingTool},
		"B": {authMatrixTool, "RaceHTTP"},
		"C": {pyExecToolName},
	} {
		in := intent(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch":"`+branch+`"}`)
		text := branchAngle(in)
		if !strings.Contains(text, "branch "+branch+"]") || !strings.Contains(text, "report a finding with its exchanges") || seen[text] {
			t.Errorf("branch %s: %q", branch, text)
		}
		seen[text] = true
		for _, tool := range tools {
			if !strings.Contains(text, tool) {
				t.Errorf("branch %s does not name %s", branch, tool)
			}
		}
		if BranchName(in) != branch {
			t.Errorf("name = %q, want %s", BranchName(in), branch)
		}
	}
	for name, in := range map[string]*db.Node{
		"no intent":       nil,
		"of the planner":  intent("planner", `{"summary":"o","branch_group_id":3,"branch":"A"}`),
		"no letter":       intent(db.OriginTournament, `{"summary":"o"}`),
		"unknown letter":  intent(db.OriginTournament, `{"summary":"o","branch":"D"}`),
		"damaged payload": intent(db.OriginTournament, `{"branch":7}`),
		"damaged winner":  intent(db.OriginTournament, `{"summary":"o","branch":"A","branch_winner_id":"x"}`),
	} {
		if text := branchAngle(in); text != "" || BranchName(in) != "" {
			t.Errorf("%s: %q", name, text)
		}
	}
	// A branch that is run again after the decision is alone.
	again := intent(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch":"B","branch_winner_id":4}`)
	if text := branchAngle(again); text != "" || BranchName(again) != "B" || !lostBranch(again) {
		t.Errorf("rerun of a lost branch: %q", text)
	}
	for name, in := range map[string]*db.Node{
		"the winner": intent(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch":"B","branch_winner_id":5}`),
		"undecided":  intent(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch":"B"}`),
		"no branch":  intent("planner", `{"summary":"o","branch":"B","branch_winner_id":4}`),
		"no letter":  intent(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch_winner_id":4}`),
	} {
		if lostBranch(in) {
			t.Errorf("%s counts as lost", name)
		}
	}
}

func TestPlannerSeesBranches(t *testing.T) {
	row := func(origin, payload string) map[string]any {
		return compactIntents([]*db.Node{{ID: 5, Kind: db.KindIntent, State: "open", Origin: origin, Payload: json.RawMessage(payload)}}, nil, nil)[0]
	}
	open := row(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch":"B"}`)
	if open["branch"] != "B" || open["branch_group_id"] != float64(3) || open["branch_winner_id"] != nil || !strings.Contains(open["branch_note"].(string), "no duplicate") {
		t.Errorf("open branch = %v", open)
	}
	lost := row(db.OriginTournament, `{"summary":"o","branch_group_id":3,"branch":"B","branch_winner_id":9}`)
	if lost["branch_winner_id"] != float64(9) || !strings.Contains(lost["branch_note"].(string), "decided") {
		t.Errorf("decided branch = %v", lost)
	}
	if plain := row("planner", `{"summary":"o","branch":"B"}`); len(plain) != 3 {
		t.Errorf("intent of the planner = %v", plain)
	}

	done := func(extra string) (out []*db.Node) {
		for id := range int64(3) {
			out = append(out, &db.Node{ID: id + 1, Kind: db.KindIntent, State: "exhausted", Payload: json.RawMessage(`{"summary":"same way"` + extra + `}`)})
		}
		return out
	}
	if got := detectInfoGainStagnation(done(""), nil, nil); len(got) != 1 {
		t.Errorf("three branches without a winner = %v", got)
	}
	if got := detectInfoGainStagnation(done(`,"branch_winner_id":1`), nil, nil); len(got) != 0 {
		t.Errorf("a decided tournament counts as stagnation: %v", got)
	}
}

// The objective continued a checkpoint. The winner decides whether that is finished, not
// the branch with the highest id.
func TestTournamentClosesTheCheckpoint(t *testing.T) {
	for winner, name := range []string{"A", "B", "C"} {
		for _, end := range []string{"done", "exhausted"} {
			ts := guardTaskStore(t)
			checkpoint := addFactIn(t, ts, map[string]any{"summary": "halfway", "outcome": "incomplete", "checkpoint": "continue at step 3"})
			objective := addIntentIn(t, ts, "continue the work", "exhausted")
			if err := ts.Link(checkpoint, db.RelDerivedFrom, objective); err != nil {
				t.Fatal(err)
			}
			node, err := ts.GetNode(objective)
			if err != nil {
				t.Fatal(err)
			}
			ids, err := ts.OpenTournament(t.Context(), node, "continue the work", nil, 3)
			if err != nil || len(ids) != 3 {
				t.Fatal(ids, err)
			}
			proof := addFactIn(t, ts, map[string]any{"summary": "proof"})
			goal, err := ts.AddGoal(map[string]any{"text": "g"}, "human")
			if err != nil {
				t.Fatal(err)
			}
			if err := ts.Link(ids[winner], db.RelYields, proof); err != nil {
				t.Fatal(err)
			}
			if ok, err := ts.LinkAndMarkGoalMet(t.Context(), proof, goal, nil); err != nil || !ok {
				t.Fatal(ok, err)
			}
			if _, _, err := ts.SettleTournaments(t.Context(), nil); err != nil {
				t.Fatal(err)
			}
			if err := ts.SetIntentState(ids[winner], end); err != nil {
				t.Fatal(err)
			}
			out, err := NewToolSet(ts, "planner").planningContinuations(t.Context(), 0, 10, "")
			if err != nil {
				t.Fatal(err)
			}
			raw, _ := json.Marshal(out)
			if open := strings.Contains(string(raw), "halfway"); open != (end != "done") {
				t.Errorf("winner %s ended %s: checkpoint offered = %v", name, end, open)
			}
		}
	}
}

// A run ends at once when a sibling won, but a report that is being written is saved.
func TestFinishReport(t *testing.T) {
	type key struct{}
	for _, cause := range []error{AbortSiblingWon, AbortKilledByPlanner} {
		run, stop := context.WithCancelCause(context.WithValue(t.Context(), key{}, 7))
		ctx, done := finishReport(run)
		if ctx.Value(key{}) != 7 || ctx.Err() != nil {
			t.Fatalf("value %v, %v", ctx.Value(key{}), ctx.Err())
		}
		stop(cause)
		select {
		case <-ctx.Done():
			if cause == AbortSiblingWon || context.Cause(ctx) != cause {
				t.Errorf("%v: ended with %v", cause, context.Cause(ctx))
			}
		case <-time.After(100 * time.Millisecond):
			if cause != AbortSiblingWon {
				t.Errorf("%v: the report goes on", cause)
			}
		}
		done()
		if ctx.Err() == nil {
			t.Errorf("%v: open after the report", cause)
		}
	}
	// It goes on for a limited time only.
	synctest.Test(t, func(t *testing.T) {
		run, stop := context.WithCancelCause(t.Context())
		ctx, done := finishReport(run)
		defer done()
		stop(AbortSiblingWon)
		time.Sleep(29 * time.Second)
		synctest.Wait()
		if ctx.Err() != nil {
			t.Error("ended early")
		}
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if context.Cause(ctx) != AbortSiblingWon {
			t.Errorf("after the limit: %v", context.Cause(ctx))
		}
	})
}

func TestCheckTournamentObjective(t *testing.T) {
	const summary = "Probe http://a.test/login as admin"
	turbo := func(ctx context.Context) context.Context {
		return intercept.WithTargetScope(ctx, intercept.TargetScope{TaskID: "1", Turbo: func() bool { return true }})
	}
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, ts *db.ExplorationStore)
		ctx   func(context.Context) context.Context
		env   string
		want  string // part of the refusal, "" = allowed
	}{
		{name: "nothing known"},
		{name: "the ended objective itself", setup: func(t *testing.T, ts *db.ExplorationStore) { addIntentIn(t, ts, summary, "exhausted") }},
		{name: "already in flight", setup: func(t *testing.T, ts *db.ExplorationStore) { addIntentIn(t, ts, summary, "running") }, want: "duplicates in-flight intent"},
		{name: "closed hypothesis", setup: func(t *testing.T, ts *db.ExplorationStore) {
			addFactIn(t, ts, map[string]any{"subtype": db.FactSubtypeHypothesis, "status": "closed", "hypothesis": summary})
		}, want: "is closed"},
		{name: "constant gate", setup: constantGate, want: "gate_constant fact"},
		{name: "constant gate in Turbo mode", setup: constantGate, ctx: turbo},
		{name: "constant gate in Turbo mode, strict by setting", setup: constantGate, ctx: turbo, env: "1", want: "gate_constant fact"},
		{name: "constant gate in ctf mode", setup: constantGate, ctx: WithCTFMode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := guardTaskStore(t)
			ctx := t.Context()
			t.Setenv("ARTEX_CTF_STRICT", "")
			t.Setenv("ARTEX_GATE_CONSTANT_STRICT", tc.env)
			if tc.setup != nil {
				tc.setup(t, ts)
			}
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			err := CheckTournamentObjective(ctx, ts, summary, nil, nil)
			if (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	// The same words on another asset are another direction.
	assets := guardTaskStore(t)
	if _, err := assets.AddIntent(map[string]any{"summary": "Probe the login", "asset_ids": []int64{7}}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if err := CheckTournamentObjective(t.Context(), assets, "Probe the login", []int64{7}, nil); err == nil {
		t.Fatal("a direction in flight on the same asset is allowed")
	}
	if err := CheckTournamentObjective(t.Context(), assets, "Probe the login", []int64{8}, nil); err != nil {
		t.Fatalf("a direction in flight on another asset: %v", err)
	}
	// Nor is one that starts from another fact.
	flying, err := assets.AddIntent(map[string]any{"summary": "Probe the search", "asset_ids": []int64{7}}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	parent, stranger := addFactIn(t, assets, map[string]any{"summary": "f"}), addFactIn(t, assets, map[string]any{"summary": "g"})
	if err := assets.Link(parent, db.RelDerivedFrom, flying); err != nil {
		t.Fatal(err)
	}
	if err := CheckTournamentObjective(t.Context(), assets, "Probe the search", nil, []int64{stranger, parent}); err == nil {
		t.Fatal("a direction in flight from the same fact is allowed")
	}
	if err := CheckTournamentObjective(t.Context(), assets, "Probe the search", nil, []int64{stranger}); err != nil {
		t.Fatalf("a direction in flight from another fact: %v", err)
	}

	// Branches share one summary, which add_intent still refuses to repeat.
	ts := guardTaskStore(t)
	objective, err := ts.GetNode(addIntentIn(t, ts, summary, "exhausted"))
	if err != nil {
		t.Fatal(err)
	}
	if ids, err := ts.OpenTournament(t.Context(), objective, summary, nil, 3); err != nil || len(ids) != 3 {
		t.Fatal(ids, err)
	}
	res := callGuardTool(t, NewToolSet(ts, "planner").addIntent(), `{"summary":"`+summary+`"}`)
	if text := res.Flatten(); !strings.Contains(text, "duplicates in-flight intent") {
		t.Fatalf("add_intent on the direction of a tournament: %s", text)
	}
}

// constantGate also makes the goal look like the one of a strict task.
func constantGate(t *testing.T, ts *db.ExplorationStore) {
	addFactIn(t, ts, map[string]any{"subtype": db.FactSubtypeGateConstant, "summary": "g", "host": "a.test", "path": "/login", "status": 403, "sample_count": 9})
	if _, err := ts.AddGoal(map[string]any{"text": "capture the flag of the CTF challenge"}, "human"); err != nil {
		t.Fatal(err)
	}
}

func addIntentIn(t *testing.T, ts *db.ExplorationStore, summary, state string) int64 {
	t.Helper()
	id, err := ts.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := ts.SetIntentState(id, state); err != nil {
		t.Fatal(err)
	}
	return id
}

func addFactIn(t *testing.T, ts *db.ExplorationStore, payload map[string]any) int64 {
	t.Helper()
	id, err := ts.AddNode(db.KindFact, payload, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestCapabilityObjective(t *testing.T) {
	type held struct {
		verb, status string
		unverified   bool
		tried        bool
		dismissed    bool
	}
	for _, tc := range []struct {
		name string
		caps []held
		want int // index of the capability, -1 = none
		says []string
	}{
		{"none", nil, -1, nil},
		{"one step from commands", []held{{verb: "write_file"}}, 0, []string{"write_file on http://a.test/x", "write to a place the server executes", "Objective: execute_command"}},
		{"one step from an administrator", []held{{verb: "read_database"}}, 0, []string{"Objective: act_as_admin"}},
		{"commands before administrator, newest first", []held{{verb: "write_file"}, {verb: "write_file"}, {verb: "read_database"}}, 1, []string{"Objective: execute_command"}},
		{"two steps away", []held{{verb: "read_file"}}, -1, nil},
		{"tried already", []held{{verb: "write_file", tried: true}}, -1, nil},
		{"unverified", []held{{verb: "write_file", unverified: true}}, -1, nil},
		{"only required", []held{{verb: "write_file", status: "required"}}, -1, nil},
		{"commands are held", []held{{verb: "write_file"}, {verb: "execute_command", tried: true}}, -1, nil},
		{"administrator is held, commands are not", []held{{verb: "act_as_admin"}, {verb: "read_database"}}, 0, []string{"Objective: execute_command"}},
		{"administrator is held and used", []held{{verb: "act_as_admin", tried: true}, {verb: "read_database"}}, -1, nil},
		{"commands were held", []held{{verb: "write_file"}, {verb: "execute_command", tried: true, dismissed: true}}, 0, []string{"Objective: execute_command"}},
		{"unknown verb", []held{{verb: "wave"}}, -1, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := guardTaskStore(t)
			var ids, untried []int64
			for _, c := range tc.caps {
				if c.status == "" {
					c.status = "held"
				}
				id := addFactIn(t, ts, map[string]any{"subtype": db.FactSubtypeCapability, "status": c.status, "verb": c.verb, "object": "http://a.test/x", "verified": !c.unverified})
				if c.dismissed {
					if err := ts.SetNodeState(id, "dismissed"); err != nil {
						t.Fatal(err)
					}
				}
				if ids = append(ids, id); !c.tried {
					untried = append(untried, id)
				}
			}
			id, summary, err := CapabilityObjective(ts, untried)
			want := int64(0)
			if tc.want >= 0 {
				want = ids[tc.want]
				tc.says = append(tc.says, fmt.Sprintf("capability #%d ", want))
			}
			if err != nil || id != want || (summary == "") != (want == 0) {
				t.Fatalf("objective = %d %q, %v; want %d", id, summary, err, want)
			}
			for _, part := range tc.says {
				if !strings.Contains(summary, part) {
					t.Errorf("summary %q lacks %q", summary, part)
				}
			}
		})
	}

	// A capability whose only proof was rejected is not held.
	ts := guardTaskStore(t)
	finding, err := ts.AddNode(db.KindFinding, map[string]any{"summary": "f", "status": "false_positive"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	id := addFactIn(t, ts, map[string]any{"subtype": db.FactSubtypeCapability, "status": "held", "verb": "write_file", "object": "x", "verified": true, "proving_ids": []int64{finding}})
	if got, _, err := CapabilityObjective(ts, []int64{id}); err != nil || got != 0 {
		t.Fatalf("objective = %d, %v; its proof is a false positive", got, err)
	}
}

// The finding of a branch belongs to it even when the worker leaves intent_id out.
func TestFindingBelongsToTheRunningIntent(t *testing.T) {
	ts := guardTaskStore(t)
	running, other := addIntentIn(t, ts, "a", "running"), addIntentIn(t, ts, "b", "running")
	for name, tc := range map[string]struct {
		field       string
		owner, want int64
	}{
		"omitted":     {"", running, running},
		"zero":        {`,"intent_id":0`, running, running},
		"given":       {fmt.Sprintf(`,"intent_id":%d`, other), running, other},
		"no intent":   {"", 0, 0},
		"another one": {"", other, other},
	} {
		tools := NewToolSet(ts, "worker")
		tools.SetOwnerNode(tc.owner)
		res := callGuardTool(t, tools.addFinding(), `{"vulnclass":"x","severity":"high","name":"`+name+`","summary":"`+name+` on http://a.test/`+strings.ReplaceAll(name, " ", "-")+`","force_register":true`+tc.field+`}`)
		var node int64
		if _, err := fmt.Sscanf(res.Flatten(), "finding recorded: %d", &node); err != nil {
			t.Fatalf("%s: %s", name, res.Flatten())
		}
		edges, err := ts.EdgesTouching([]int64{node})
		if err != nil {
			t.Fatal(err)
		}
		var from int64
		for _, e := range edges {
			if e.Rel == db.RelYields {
				from = e.From
			}
		}
		if from != tc.want {
			t.Errorf("%s: yielded by %d, want %d", name, from, tc.want)
		}
	}
}

// branchLab is a tournament of three branches with a real evidence store. A sibling wins
// at the start of the call named at.
type branchLab struct {
	*evidence.Store
	d        *db.DB
	ts       *db.ExplorationStore
	task     int64
	branches []int64
	x        map[string]string // name to id of a recorded exchange

	trap  string // name of an exchange that is suspected to be a decoy
	at    string
	win   func()
	known db.RecordedFinding // what the triage answers
}

func newBranchLab(t *testing.T) *branchLab {
	t.Helper()
	previous := FindingTrafficBindingEnabled()
	SetFindingTrafficBindingEnabled(func() bool { return true })
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(previous) })
	d := testDB(t)
	t.Cleanup(func() { _ = d.Close() })
	ensureTestSecrets(t, d)
	task, err := d.CreateTask("branches", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	})
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	l := &branchLab{Store: evidence.New(d, tr, t.TempDir()), d: d, ts: d.Exploration(task.ExplorationID), task: task.ID, x: map[string]string{}}
	for name, answer := range map[string][2]string{
		"empty": {"302 Found\r\nLocation: /a", ""}, "page": {"200 OK\r\nContent-Type: text/html", "<script>alert(1)</script>"}, "trap": {"200 OK\r\nContent-Type: text/html", "<script>alert(1)</script>"}, "other": {"200 OK", "x"},
	} {
		if l.x[name], err = tr.RecordWireExchange(traffic.WireExchange{TaskID: strconv.FormatInt(task.ID, 10), Method: "GET", URL: "https://app.test/a?q=1",
			RequestHead: []byte("GET /a?q=1 HTTP/1.1\r\nHost: app.test\r\n\r\n"), ResponseHead: []byte("HTTP/1.1 " + answer[0] + "\r\n\r\n"), ResponseBody: []byte(answer[1])}); err != nil {
			t.Fatal(err)
		}
	}
	l.open(t)
	return l
}

// open ends the branches and opens a tournament of three on another objective.
func (l *branchLab) open(t *testing.T) {
	t.Helper()
	for _, id := range l.branches {
		if err := l.ts.SetIntentState(id, "exhausted"); err != nil {
			t.Fatal(err)
		}
	}
	objective, err := l.ts.GetNode(addIntentIn(t, l.ts, "o", "exhausted"))
	if err != nil {
		t.Fatal(err)
	}
	if l.branches, err = l.ts.OpenTournament(t.Context(), objective, "o", nil, 3); err != nil || len(l.branches) != 3 {
		t.Fatal(l.branches, err)
	}
}

func (l *branchLab) SuspectedDecoys(context.Context, int64, []string) (map[string]string, error) {
	return map[string]string{l.x[l.trap]: "a trap"}, nil
}

func (l *branchLab) enter(call string) {
	if call == l.at {
		l.win()
		time.Sleep(50 * time.Millisecond)
	}
}

func (l *branchLab) FindingExchange(ctx context.Context, task int64, id string) (traffic.AccessExchange, error) {
	l.enter("exchange")
	return l.Store.FindingExchange(ctx, task, id)
}

func (l *branchLab) BindBetterForTask(ctx context.Context, task, finding int64, refs []db.TrafficRef, text string) (*db.FindingTraffic, []string, error) {
	l.enter("bind")
	return l.Store.BindBetterForTask(ctx, task, finding, refs, text)
}

func (l *branchLab) Duplicate(ctx context.Context, _ TriageCandidate, _ []TriageCandidate) (DuplicateAnswer, error) {
	l.enter("triage")
	return DuplicateAnswer{DuplicateOf: l.known.FindingID, DuplicateOfNode: l.known.NodeID, Confidence: 0.99}, ctx.Err()
}

// report calls report_finding for intent. refs are pairs of an exchange and its role.
func (l *branchLab) report(t *testing.T, ctx context.Context, intent int64, class, name string, refs ...string) string {
	t.Helper()
	tools := NewToolSet(l.ts, "work#1")
	tools.SetTaskID(l.task)
	tools.SetOwnerNode(intent)
	tools.SetFindingRecorder(l)
	tools.notifyFinding = func(int64, string) {}
	if l.known.FindingID != 0 {
		tools.SetTriageClient(l)
	}
	var cited []db.TrafficRef
	for pair := range slices.Chunk(refs, 2) {
		cited = append(cited, db.TrafficRef{TrafficID: l.x[pair[0]], Role: pair[1]})
	}
	input, err := json.Marshal(map[string]any{"vulnclass": class, "severity": "high", "name": name, "summary": name + " on https://app.test/a?q=1", "traffic_refs": cited})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tools.addFinding().Call(ctx, input, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

func (l *branchLab) winner(t *testing.T) (branch string) {
	t.Helper()
	decided, _, err := l.ts.SettleTournaments(t.Context(), FindingDoubts())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range decided {
		branch += d.Branch
	}
	return branch
}

// A sibling wins while a branch reports, before anything is written. The report leaves
// what it leaves without that.
func TestReportSurvivesTheWinOfASibling(t *testing.T) {
	for at, tc := range map[string]struct {
		class, name string
		refs        []string
		triage      bool
		want        string // findings and how many exchanges they have
	}{
		"exchange": {"xss", "XSS in q", []string{"empty", "proof"}, false, "Weak hash 0"},
		"triage":   {"crypto", "Passwords are stored as MD5", nil, true, "Weak hash 0"},
		"bind":     {"hash", "Weak hash", []string{"other", "proof"}, false, "Weak hash 1"},
	} {
		for _, wins := range []bool{false, true} {
			l := newBranchLab(t)
			l.report(t, t.Context(), l.branches[0], "hash", "Weak hash")
			var known db.RecordedFinding
			if err := l.d.QueryRow(`SELECT id, node_id FROM findings WHERE task_id=$1`, l.task).Scan(&known.FindingID, &known.NodeID); err != nil {
				t.Fatal(err)
			}
			if tc.triage {
				l.known = known
			}
			run, stop := context.WithCancelCause(t.Context())
			reached := false
			l.at, l.win = at, func() {
				if reached = true; wins {
					stop(AbortSiblingWon)
				}
			}
			answer := l.report(t, run, l.branches[1], tc.class, tc.name, tc.refs...)
			stop(nil)
			var left string
			if err := l.d.QueryRow(`SELECT string_agg(f.name||' '||(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id), '; ' ORDER BY f.id)
FROM findings f WHERE f.task_id=$1`, l.task).Scan(&left); err != nil {
				t.Fatal(err)
			}
			if !reached || left != tc.want {
				t.Errorf("%s, a sibling wins %v: reached %v, findings %q, want %q: %s", at, wins, reached, left, tc.want, answer)
			}
		}
	}
}

// Who wins with a finding that was reported before. A report counts with an exchange that
// it calls a proof, and one without a doubt leaves the doubt on an earlier one behind.
func TestWhoWinsWithAKnownFinding(t *testing.T) {
	type report struct {
		branch         int    // -1 = an intent of the planner
		exchange, role string // "" = another tournament begins
	}
	for name, tc := range map[string]struct {
		reports []report
		late    bool // the reporter binds a proof at the end
		want    string
	}{
		"a doubted proof":                     {[]report{{0, "empty", "proof"}}, false, ""},
		"the page that the check asked for":   {[]report{{0, "empty", "proof"}, {0, "page", "proof"}}, false, "A"},
		"the page from another branch":        {[]report{{0, "empty", "proof"}, {1, "page", "verification"}}, false, "B"},
		"a doubted proof after a good one":    {[]report{{0, "page", "supporting"}, {1, "empty", "proof"}}, false, ""},
		"a decoy after a good one":            {[]report{{0, "page", "supporting"}, {1, "trap", "proof"}}, false, ""},
		"an exchange that only supports":      {[]report{{0, "page", "supporting"}, {1, "other", "supporting"}}, false, ""},
		"it does not take the later proof":    {[]report{{0, "page", "supporting"}, {1, "other", "supporting"}}, true, "A"},
		"nor what a normal intent has proven": {[]report{{-1, "page", "proof"}, {1, "other", "supporting"}}, false, ""},
		"an exchange that has another role":   {[]report{{-1, "page", "supporting"}, {1, "page", "proof"}}, false, ""},
		"the page after a doubt from before":  {[]report{{-1, "empty", "proof"}, {}, {0, "page", "proof"}}, false, "A"},
		"a second page after one from before": {[]report{{-1, "page", "proof"}, {}, {0, "other", "proof"}}, false, ""},
	} {
		l := newBranchLab(t)
		l.trap = "trap"
		planner := addIntentIn(t, l.ts, "p", "running")
		for _, r := range tc.reports {
			if r.exchange == "" {
				l.open(t)
				continue
			}
			intent := planner
			if r.branch >= 0 {
				intent = l.branches[r.branch]
			}
			if text := l.report(t, t.Context(), intent, "stored xss", "Stored XSS", r.exchange, r.role); !strings.Contains(text, "finding") {
				t.Fatalf("%s: %s", name, text)
			}
		}
		if tc.late {
			var finding int64
			if err := l.d.QueryRow(`SELECT id FROM findings WHERE task_id=$1`, l.task).Scan(&finding); err != nil {
				t.Fatal(err)
			}
			if _, err := l.BindForTask(t.Context(), l.task, finding, []db.TrafficRef{{TrafficID: l.x["empty"], Role: "proof"}}); err != nil {
				t.Fatal(err)
			}
		}
		if got := l.winner(t); got != tc.want {
			t.Errorf("%s: winner %q, want %q", name, got, tc.want)
		}
	}
}

// A branch that ended before the decision left a checkpoint. It is not offered to the
// planner once another branch won.
func TestCheckpointOfALostBranch(t *testing.T) {
	for _, tc := range []struct {
		state string
		won   bool
	}{{"exhausted", false}, {"exhausted", true}, {"blocked", true}, {"stopped", true}} {
		l, won := newBranchLab(t), tc.won
		if err := l.ts.SetIntentState(l.branches[1], tc.state); err != nil {
			t.Fatal(err)
		}
		if err := l.ts.Link(l.branches[1], db.RelYields, addFactIn(t, l.ts, map[string]any{"subtype": factSubtypeAutoCheckpoint, "summary": "halfway",
			"outcome": "incomplete", "checkpoint": "Stopped: the turn limit of the run was reached."})); err != nil {
			t.Fatal(err)
		}
		if won {
			l.report(t, t.Context(), l.branches[0], "stored xss", "Stored XSS", "page", "proof")
			if got := l.winner(t); got != "A" {
				t.Fatalf("winner %q", got)
			}
		}
		out, err := NewToolSet(l.ts, "planner").planningContinuations(t.Context(), 0, 10, "")
		if err != nil {
			t.Fatal(err)
		}
		if raw, _ := json.Marshal(out); strings.Contains(string(raw), "halfway") == won {
			t.Errorf("%s, another branch won %v: %s", tc.state, won, raw)
		}
	}
}
