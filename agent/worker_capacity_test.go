package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

func TestDispatchBudgetSaturatedKeepsFloor(t *testing.T) {
	idle, cap := dispatchBudget(3, 0, 3)
	if idle != 0 || cap != 4 {
		t.Fatalf("dispatchBudget(3,0,3) = (%d,%d), want (0,4)", idle, cap)
	}
}

func TestDispatchBudgetIdleSlotsRaiseCap(t *testing.T) {
	idle, cap := dispatchBudget(20, 1, 2)
	if idle != 17 || cap != 17 {
		t.Fatalf("dispatchBudget(20,1,2) = (%d,%d), want (17,17)", idle, cap)
	}
}

func TestDispatchBudgetOvercommittedClampsIdle(t *testing.T) {
	idle, cap := dispatchBudget(3, 5, 2)
	if idle != 0 || cap != 4 {
		t.Fatalf("dispatchBudget(3,5,2) = (%d,%d), want (0,4)", idle, cap)
	}
}

func TestPlannerCapacityLineSaturated(t *testing.T) {
	got := workerCapacityLine(3, 0, 3)
	want := "Worker capacity: 3 workers, 3 running, 0 ready, 0 idle slots. Submit at most 4 independent non-duplicate intents this round; serial-chain and duplicate rules still apply."
	if got != want {
		t.Fatalf("capacity line\n got: %q\nwant: %q", got, want)
	}
}

func TestPlannerCapacityLineIdleSlots(t *testing.T) {
	got := workerCapacityLine(20, 1, 2)
	want := "Worker capacity: 20 workers, 2 running, 1 ready, 17 idle slots. Submit at most 17 independent non-duplicate intents this round; serial-chain and duplicate rules still apply."
	if got != want {
		t.Fatalf("capacity line\n got: %q\nwant: %q", got, want)
	}
	if strings.Count(got, "17 idle slots. Submit at most 17") != 1 {
		t.Fatalf("capacity line %q lacks the 17-slot budget", got)
	}
}

// The round tail at 9c5069c was exactly "\n\n" + planningRoundContract.
func TestPlannerCapacityLineNilCapacityKeepsRoundTail(t *testing.T) {
	p := NewPlanner(nil, "fixture", t.TempDir(), nil, 100000, 4)
	snap := db.PlanningSnapshot{Ready: 1, Running: 2}
	if got, want := p.roundContract(7, snap, false), "\n\n"+planningRoundContract; got != want {
		t.Fatalf("nil capacity tail\n got: %q\nwant: %q", got, want)
	}
}

func TestPlannerCapacityLineWiredAppendsAfterContract(t *testing.T) {
	p := NewPlanner(nil, "fixture", t.TempDir(), nil, 100000, 4)
	var asked []int64
	p.SetWorkerCapacity(func(id int64) int { asked = append(asked, id); return 20 })
	got := p.roundContract(7, db.PlanningSnapshot{Ready: 1, Running: 2}, false)
	want := "\n\n" + planningRoundContract + "\n\nWorker capacity: 20 workers, 2 running, 1 ready, 17 idle slots. Submit at most 17 independent non-duplicate intents this round; serial-chain and duplicate rules still apply."
	if got != want {
		t.Fatalf("wired tail\n got: %q\nwant: %q", got, want)
	}
	if len(asked) != 1 || asked[0] != 7 {
		t.Fatalf("capacity asked for %v, want [7]", asked)
	}
}

// On a terminal round the capacity line says 0 new intents instead of sizing to
// idle slots, and the task worker count is not even consulted (nothing to size).
func TestPlannerCapacityLineFinalRoundSaysZero(t *testing.T) {
	p := NewPlanner(nil, "fixture", t.TempDir(), nil, 100000, 4)
	var asked []int64
	p.SetWorkerCapacity(func(id int64) int { asked = append(asked, id); return 20 })
	got := p.roundContract(7, db.PlanningSnapshot{Ready: 1, Running: 2}, true)
	want := "\n\n" + planningRoundContract + "\n\n" + workerCapacityFinalLine
	if got != want {
		t.Fatalf("final-round tail\n got: %q\nwant: %q", got, want)
	}
	if strings.Contains(got, "idle slots") {
		t.Fatalf("final-round tail still carries an idle-slot budget:\n%s", got)
	}
	if !strings.Contains(got, "at most 0 new intents") {
		t.Fatalf("final-round tail does not cap at 0 new intents:\n%s", got)
	}
	if len(asked) != 0 {
		t.Fatalf("final round consulted the worker count %d times, want 0", len(asked))
	}
}

func TestPlannerTemplateNamesCapacityLine(t *testing.T) {
	const want = "the intents array, at most the number given in the Worker capacity line (4 if absent); don't call it once per item"
	if strings.Count(plannerDefaultTmpl, want) != 1 {
		t.Fatalf("planner template does not carry %q once", want)
	}
	if strings.Contains(plannerDefaultTmpl, "at most 4 highest-value ones") {
		t.Fatal("planner template still carries the fixed 4-intent cap")
	}
}

// capacityPlanFixture runs one real Plan round over a task with one ready and
// two running intents; the provider only records the user message it is sent.
func capacityPlanFixture(t *testing.T, capacity func(int64) int) (string, []int64) {
	return capacityPlanFixtureCtx(t, capacity, nil)
}

// capacityPlanFixtureCtx is capacityPlanFixture with an optional ctx decorator,
// so terminal-round tests can mark the round final (task-timeout) or budget
// wrap-up before Plan runs for real.
func capacityPlanFixtureCtx(t *testing.T, capacity func(int64) int, ctxMod func(context.Context) context.Context) (string, []int64) {
	t.Helper()
	var userMsgs []string
	// Recording stub: only the provider is replaced; dispatchBudget, the capacity
	// line and planOnce run for real.
	provider := &progressProbeProvider{response: func(_ int, req llm.CompletionRequest) (llm.Message, string, error) {
		for _, m := range req.Messages {
			if m.Role == llm.RoleUser {
				userMsgs = append(userMsgs, m.Text())
			}
		}
		return progressText("Existing work is advancing the goal."), "end_turn", nil
	}}
	p, s, id := progressFixture(t, provider)
	for i, summary := range []string{"ready comparison", "running comparison A", "running comparison B"} {
		intent, err := s.AddIntent(map[string]any{"summary": summary}, 0, nil, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		if i > 0 {
			if ok, err := s.ClaimIntent(intent, "existing-worker"); err != nil || !ok {
				t.Fatalf("claim %d: ok=%v err=%v", intent, ok, err)
			}
		}
	}
	snap, err := s.PlanningSnapshot(t.Context())
	if err != nil || snap.Ready != 1 || snap.Running != 2 {
		t.Fatalf("snapshot ready=%d running=%d err=%v, want ready=1 running=2", snap.Ready, snap.Running, err)
	}
	var asked []int64
	if capacity != nil {
		p.SetWorkerCapacity(func(tid int64) int { asked = append(asked, tid); return capacity(tid) })
	}
	ctx := t.Context()
	if ctxMod != nil {
		ctx = ctxMod(ctx)
	}
	met, _, err := p.Plan(ctx, id, nil, s, "comparison", nil, nil, nil)
	if err != nil || met || provider.calls != 1 {
		t.Fatalf("met=%v calls=%d err=%v", met, provider.calls, err)
	}
	// The session also sends a currentDate reminder as a user message; the round
	// input is the one user message carrying the planning round contract.
	var rounds []string
	for _, m := range userMsgs {
		if strings.Contains(m, planningRoundContract) {
			rounds = append(rounds, m)
		}
	}
	if len(rounds) != 1 {
		t.Fatalf("captured %d round inputs among %d user messages, want 1", len(rounds), len(userMsgs))
	}
	for i := range asked {
		if asked[i] != id {
			t.Fatalf("capacity asked for task %d, want %d", asked[i], id)
		}
	}
	return rounds[0], asked
}

func TestPlannerCapacityLinePlanSendsBudget(t *testing.T) {
	msg, asked := capacityPlanFixture(t, func(int64) int { return 20 })
	line := "Worker capacity: 20 workers, 2 running, 1 ready, 17 idle slots. Submit at most 17 independent non-duplicate intents this round; serial-chain and duplicate rules still apply."
	if n := strings.Count(msg, line); n != 1 {
		t.Fatalf("user message carries the 17-slot line %d times, want 1:\n%s", n, msg)
	}
	if !strings.HasSuffix(msg, "\n\n"+planningRoundContract+"\n\n"+line) {
		t.Fatalf("user message does not end with contract + capacity line:\n%s", msg)
	}
	if len(asked) != 1 {
		t.Fatalf("capacity called %d times, want 1", len(asked))
	}
}

func TestPlannerCapacityLinePlanNilCapacityUnchanged(t *testing.T) {
	msg, asked := capacityPlanFixture(t, nil)
	if strings.Contains(msg, "Worker capacity:") {
		t.Fatalf("nil capacity user message carries a capacity line:\n%s", msg)
	}
	if !strings.HasSuffix(msg, "\n\n"+planningRoundContract) {
		t.Fatalf("nil capacity user message does not end with the round contract:\n%s", msg)
	}
	if len(asked) != 0 {
		t.Fatalf("capacity called %d times, want 0", len(asked))
	}
}

// assertFinalRoundCapacity checks that a terminal-round Plan appended the 0-intent
// capacity line (not the idle-slot budget) as the last text of the round input.
func assertFinalRoundCapacity(t *testing.T, msg string, asked []int64) {
	t.Helper()
	if !strings.HasSuffix(msg, "\n\n"+planningRoundContract+"\n\n"+workerCapacityFinalLine) {
		t.Fatalf("terminal round does not end with the 0-intent capacity line:\n%s", msg)
	}
	if strings.Contains(msg, "idle slots") {
		t.Fatalf("terminal round still carries an idle-slot budget:\n%s", msg)
	}
	if len(asked) != 0 {
		t.Fatalf("terminal round consulted the worker count %d times, want 0", len(asked))
	}
}

// Round kind 1: the task-timeout final round (TaskClock.Final) — the capacity line
// says 0 new intents, matching the wrap-up the final round already splices in.
func TestPlannerCapacityLinePlanFinalRoundSaysZero(t *testing.T) {
	msg, asked := capacityPlanFixtureCtx(t, func(int64) int { return 20 },
		func(ctx context.Context) context.Context { return WithTaskClock(ctx, TaskClock{Final: true}) })
	assertFinalRoundCapacity(t, msg, asked)
}

// Round kind 2: the budget wrap-up round (BudgetRound.WrapUp) — same 0-intent line.
func TestPlannerCapacityLinePlanBudgetWrapupSaysZero(t *testing.T) {
	msg, asked := capacityPlanFixtureCtx(t, func(int64) int { return 20 },
		func(ctx context.Context) context.Context { return WithBudgetRound(ctx, BudgetRound{WrapUp: true}) })
	assertFinalRoundCapacity(t, msg, asked)
}
