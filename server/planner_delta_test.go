package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// Without quiet mode an edge round runs for whatever changed the task, and is skipped when
// only a nudge asked for it and nothing came in since the last round.
func TestNothingNewForThePlanner(t *testing.T) {
	_, task, e := planningLoopFixture(t)
	s := task.Store
	add := func(kind, state, origin string, payload map[string]any) int64 {
		t.Helper()
		id, err := s.AddNode(kind, payload, 0, state, origin, nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	planned := func() { // as at the end of a round
		t.Helper()
		task.mustPlan.Store(false)
		task.drainTriggers()
		node, err := s.LastNodeID()
		if err != nil {
			t.Fatal(err)
		}
		mark, err := s.PlanMark()
		if err != nil {
			t.Fatal(err)
		}
		e.planSeen.Store(task.ID, node)
		e.planMarks.Store(task.ID, mark)
	}
	open := add(db.KindIntent, "open", "planner", map[string]any{"summary": "queued"})
	running := add(db.KindIntent, "running", "planner", map[string]any{"summary": "under way"})
	if e.nothingNew(task) {
		t.Fatal("the first round of a task was skipped")
	}
	for _, tc := range []struct {
		name string
		do   func()
		skip bool
	}{
		{"a bare nudge", task.nudge, true},
		{"a finding that matched a known one", func() { task.NotifyFinding(running, "known") }, true},
		{"a hypothesis of the planner itself", func() {
			add(db.KindFact, "confirmed", "planner", map[string]any{"subtype": db.FactSubtypeHypothesis})
			task.nudge()
		}, true},
		{"a new fact", func() { add(db.KindFact, "confirmed", "worker", map[string]any{"summary": "new"}); task.nudge() }, false},
		{"a new finding", func() {
			add(db.KindFinding, "confirmed", "worker", map[string]any{"summary": "bug"})
			task.NotifyFinding(running, "bug")
		}, false},
		{"a finished worker", func() { task.NotifyDone(running) }, false},
		{"an operator", task.Notify, false},
		{"a hint", func() { task.NotifyHint("human", []string{"look here"}) }, false},
		{"a callback", func() { task.NotifyOOB(running, "dns") }, false},
		{"an approval", func() { task.NotifyApproval("approved") }, false},
		{"a refused completion", func() { e.queueCompletionRetry(task) }, false},
		{"another asset", func() {
			var id int64
			if err := e.m.pg.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('root_domain','delta-'||$1::bigint||'.test',ARRAY[$1::bigint]) RETURNING id`, mustTaskID(t, task.ID)).Scan(&id); err != nil {
				t.Fatal(err)
			}
			if err := e.m.pg.Assets().SetTaskAssetSource(mustTaskID(t, task.ID), id, "agent", "test", nil); err != nil {
				t.Fatal(err)
			}
			task.nudge()
		}, false},
		{"a failed round before", func() { e.planMarks.Delete(task.ID); task.nudge() }, false},
		{"no intent waits", func() {
			if err := s.SetNodeState(open, "done"); err != nil {
				t.Fatal(err)
			}
			task.nudge()
		}, false},
	} {
		planned()
		tc.do()
		events := task.pendingEvents()
		if got := e.nothingNew(task); got != tc.skip {
			t.Errorf("%s: skipped %v, want %v", tc.name, got, tc.skip)
		}
		if left := task.pendingEvents(); tc.skip && left != 0 || !tc.skip && left != events {
			t.Errorf("%s: %d of %d triggers left", tc.name, left, events)
		}
	}

	// An event that comes in after the look at the task is not dropped with the others.
	task.drainTriggers()
	task.queueFinding(running, "a")
	task.queueFinding(running, "b")
	if task.dropFindings(1) || task.pendingEvents() != 2 || !task.dropFindings(2) || task.pendingEvents() != 0 {
		t.Fatal("a finding was dropped unseen")
	}
	// Neither is a finished worker whose wake-up comes a moment after its trigger.
	task.NotifyDone(running)
	task.mustPlan.Store(false)
	if task.dropFindings(1) || task.pendingEvents() != 1 {
		t.Fatal("a finished worker was dropped")
	}
}

// The loop itself: workers go on, the planner is nudged time and again, and no model call
// is made until a result comes in.
func TestPlannerLoopWaitsForNews(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	off := false
	if _, err := m.UpdateTaskMetadata(task.ID, db.TaskPatch{PlanQuietMode: &off}); err != nil {
		t.Fatal(err)
	}
	provider := &planningLoopProvider{}
	provider.response = func(call int, _ llm.CompletionRequest) (llm.Message, string, error) {
		if call == 1 {
			return planningTool("add_intent", map[string]any{"summary": "Compare supplied fixture A=2 and B=3"}), "tool_use", nil
		}
		return planningText("Queued."), "end_turn", nil
	}
	p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	w, _ := fixtureWorker(t)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); e.plannerLoop(ctx, task) }() // no worker loop: the intent stays queued
	t.Cleanup(func() { cancel(); <-done })
	rounds := func() (n int) {
		t.Helper()
		if err := m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='round'`, task.Store.ID()).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	marked := func() bool { _, ok := e.planMarks.Load(task.ID); return ok }
	task.Notify()
	waitPlanning(t, 5*time.Second, marked)
	calls := provider.calls.Load()
	for range 5 {
		task.nudge()
		task.NotifyFinding(1, "matched a known finding")
		time.Sleep(60 * time.Millisecond)
	}
	if provider.calls.Load() != calls || rounds() != 1 {
		t.Fatalf("%d rounds and %d more model calls without news", rounds(), provider.calls.Load()-calls)
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "a cookie is set"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	task.nudge()
	waitPlanning(t, 5*time.Second, func() bool { return rounds() == 2 })
}

// A task on a single host: a branch that spent its turns goes later, and the planner is
// told once it is over the budget.
func TestVerifyBudgetOnASingleHost(t *testing.T) {
	for _, tc := range []struct {
		budget string
		spent  int  // branches over the budget
		first  bool // the spent branch still goes first
	}{{"0", 0, true}, {"60", 0, true}, {"50", 1, false}, {"20", 2, false}} {
		t.Setenv("ARTEX_VERIFY_BUDGET_TURNS", tc.budget)
		l := newPuctLab(t)
		turns := func(summary string, n int) {
			t.Helper()
			l.finished("exhausted", summary)
			if _, err := l.m.pg.Exec(`INSERT INTO activity(exploration_id,node_id,kind)
SELECT $1,(SELECT max(id) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='exhausted'),'usage' FROM generate_series(1,$2)`, l.task.Store.ID(), n); err != nil {
				t.Fatal(err)
			}
		}
		a := l.intent(9, "planner", "try https://a.test/login")
		b := l.intent(6, "planner", "try https://a.test/other")
		turns("look at https://a.test/third", 40)
		turns("tried https://a.test/login", 60)
		got := l.e.spentBranches(t.Context(), l.task)
		if len(got) != tc.spent || tc.spent > 0 && (got[0].Turns != 60 || got[0].Path != (db.PuctPath{Host: "a.test", Route: "/login"})) {
			t.Fatalf("budget %s: spent branches %+v", tc.budget, got)
		}
		if tc.first {
			l.want("budget "+tc.budget, l.claims(2), a, b)
		} else {
			l.want("budget "+tc.budget, l.claims(2), b, a)
		}
	}
}
