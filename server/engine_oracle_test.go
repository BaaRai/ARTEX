package server

import (
	"context"
	"errors"
	"iter"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// oracleLoopProvider plays a planner whose first round meets the task's last
// goal and calls goal_met, and an oracle that denies the verdict.
type oracleLoopProvider struct {
	store   *db.ExplorationStore
	goal    int64
	turn    atomic.Int64
	oracles atomic.Int64
}

func (p *oracleLoopProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	events := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	switch {
	case len(req.System) > 0 && strings.Contains(req.System[0], "You are the ORACLE"):
		p.oracles.Add(1)
		events = []llm.StreamEvent{{Type: llm.SETextDelta, Text: `{"met":false,"reason":"no bound evidence"}`}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	case p.turn.Add(1) == 1:
		_ = p.store.SetNodeState(p.goal, "met") // stands in for prove_goal
		events = []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "call-1", ToolName: "goal_met"},
			{Type: llm.SEToolInputJSON, Text: `{"reason":"goal proved by the fixture"}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		}
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *oracleLoopProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// The planner loop's "all goals met" verdict goes through the oracle before the
// task lands done: with the knob on, a deny keeps the task open and reopens the
// goal instead of settling it.
func TestPlannerLoopGoalMetConsultsOracle(t *testing.T) {
	f := newTargetScopeFixture(t)
	if err := f.m.SetGoalOracle(true); err != nil {
		t.Fatal(err)
	}
	task := f.newTask(t)
	goals, err := task.Store.ListByKind(db.KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals = %+v, %v", goals, err)
	}
	p := &oracleLoopProvider{store: task.Store, goal: goals[0].ID}
	f.usePlanner(p)
	f.runPlannerLoop(t, task)
	task.Notify()
	waitUntil(t, "the oracle verdict or a settled task", func() bool {
		return p.oracles.Load() > 0 || isTerminalStatus(f.m.TaskStatus(task.ID))
	})
	if st := f.m.TaskStatus(task.ID); st == "done" {
		t.Fatalf("planner loop settled done with %d oracle calls, want the oracle to gate it", p.oracles.Load())
	}
	waitUntil(t, "the denied goal to reopen", func() bool { return goalState(t, task, goals[0].ID) == "open" })
	if st := f.m.TaskStatus(task.ID); st == "done" {
		t.Fatal("denied completion still settled the task done")
	}
}

// Onda 3.1 oracle gate tests: the engine's completion verdict goes through a
// Reason pass before "done" lands — knob off = byte-parity with today,
// deny = goals reopen and the task keeps exploring, provider failure =
// fail-open (a broken oracle must never block completion forever).

type oracleGateStub struct {
	calls   int
	verdict string
	err     error
}

func (p *oracleGateStub) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func (p *oracleGateStub) Complete(_ context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	acc := llm.NewAccumulator()
	acc.Add(llm.StreamEvent{Type: llm.SEMessageStart})
	acc.Add(llm.StreamEvent{Type: llm.SETextDelta, Text: p.verdict})
	acc.Add(llm.StreamEvent{Type: llm.SEMessageDelta})
	return acc.Message(), "", llm.Usage{}, nil
}

func newOracleGateFixture(t *testing.T) (*Manager, *Engine, *Task) {
	t.Helper()
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	e := NewEngine(m)
	created, err := m.CreateTaskWithOptions("oracle gate probe", "goal que atravessa o gate do oracle em direcao ao alvo local localhost:8787 com criterio de sucesso reproduzivel e verificavel no grafo", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(created.ID, DeleteTaskOptions{}) })
	task, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not found after creation")
	}
	return m, e, task
}

func plantMetGoal(t *testing.T, task *Task) int64 {
	t.Helper()
	gid, err := task.Store.AddGoal(map[string]any{"summary": "goal met g1"}, "seed")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(gid, "met"); err != nil {
		t.Fatal(err)
	}
	return gid
}

func goalState(t *testing.T, task *Task, gid int64) string {
	t.Helper()
	nodes, err := task.Store.PlanningGoals(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.ID == gid {
			return n.State
		}
	}
	t.Fatalf("goal #%d not found in PlanningGoals", gid)
	return ""
}

func TestOracleConfirmsKnobOffSkipsProvider(t *testing.T) {
	m, e, task := newOracleGateFixture(t)
	m.SetGoalOracle(false)
	gid := plantMetGoal(t, task)
	stub := &oracleGateStub{verdict: `{"met":true,"reason":"x"}`}
	planner := agent.NewPlanner(stub, "test-model", t.TempDir(), nil, 0, 3)
	if !e.oracleConfirms(context.Background(), task, planner, "all goals met") {
		t.Fatal("knob off must confirm without consulting the oracle")
	}
	if stub.calls != 0 {
		t.Fatalf("knob off made %d oracle calls, want 0", stub.calls)
	}
	if got := goalState(t, task, gid); got != "met" {
		t.Fatalf("goal state = %q, want met untouched", got)
	}
}

func TestOracleConfirmsDenyReopensGoal(t *testing.T) {
	m, e, task := newOracleGateFixture(t)
	m.SetGoalOracle(true)
	gid := plantMetGoal(t, task)
	stub := &oracleGateStub{verdict: `{"met":false,"reason":"thin evidence on g1"}`}
	planner := agent.NewPlanner(stub, "test-model", t.TempDir(), nil, 0, 3)
	if e.oracleConfirms(context.Background(), task, planner, "all goals met") {
		t.Fatal("deny verdict must keep the task exploring")
	}
	if stub.calls != 1 {
		t.Fatalf("calls = %d, want 1", stub.calls)
	}
	if got := goalState(t, task, gid); got != "open" {
		t.Fatalf("denied goal state = %q, want reopened to open", got)
	}
}

func TestOracleConfirmsConfirmKeepsGoalMet(t *testing.T) {
	m, e, task := newOracleGateFixture(t)
	m.SetGoalOracle(true)
	gid := plantMetGoal(t, task)
	stub := &oracleGateStub{verdict: `{"met":true,"reason":"proved by bound finding"}`}
	planner := agent.NewPlanner(stub, "test-model", t.TempDir(), nil, 0, 3)
	if !e.oracleConfirms(context.Background(), task, planner, "all goals met") {
		t.Fatal("confirm verdict must allow done")
	}
	if got := goalState(t, task, gid); got != "met" {
		t.Fatalf("confirmed goal state = %q, want met", got)
	}
}

func TestOracleConfirmsProviderErrorFailsOpen(t *testing.T) {
	m, e, task := newOracleGateFixture(t)
	m.SetGoalOracle(true)
	gid := plantMetGoal(t, task)
	stub := &oracleGateStub{err: errors.New("judge lane down")}
	planner := agent.NewPlanner(stub, "test-model", t.TempDir(), nil, 0, 3)
	if !e.oracleConfirms(context.Background(), task, planner, "all goals met") {
		t.Fatal("provider error must fail open toward done (log carries the miss)")
	}
	if got := goalState(t, task, gid); got != "met" {
		t.Fatalf("fail-open must not reopen, state = %q", got)
	}
}

// A pause, delete or timeout settlement cancels the round's ctx during the
// oracle call: that error is no provider failure, and confirming it would
// set the task done over the pause. The goals stay met for the next round.
func TestOracleConfirmsCancelledCallDoesNotConfirm(t *testing.T) {
	m, e, task := newOracleGateFixture(t)
	m.SetGoalOracle(true)
	gid := plantMetGoal(t, task)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	stub := &oracleGateStub{err: context.Canceled}
	planner := agent.NewPlanner(stub, "test-model", t.TempDir(), nil, 0, 3)
	if e.oracleConfirms(ctx, task, planner, "all goals met") {
		t.Fatal("a cancelled oracle call confirmed completion")
	}
	if got := goalState(t, task, gid); got != "met" {
		t.Fatalf("a cancelled call is no deny, state = %q, want met", got)
	}
}
