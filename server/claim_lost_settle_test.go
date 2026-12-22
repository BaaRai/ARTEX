package server

import (
	"context"
	"fmt"
	"iter"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// claimLostProvider holds its first model call until the run context is
// cancelled — the claim-loss cancellation lands while the run is mid-flight —
// and then finishes with a plain-text completion. That is the shape of a run
// which had completed when its claim was lost (#1195): the terminal reason is
// ReasonCompleted and Execute returns no error.
type claimLostProvider struct{}

func (claimLostProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
			panic("claimLostProvider: the run context was never cancelled")
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "probe finished"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (claimLostProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, claimLostProvider{}.Stream, req)
}

// sweepClaimedIntent claims a fresh intent for "work#1", expires its claim on
// the database clock and sweeps it back to open with ResetRunningIntents. With
// reClaim, "work#2" takes the swept intent over before the run settles. It
// returns the original claim token and generation; the run under test carries a
// superseded token, as a stale worker's does after a takeover.
func sweepClaimedIntent(t *testing.T, f *targetScopeFixture, task *Task, intentID int64, reClaim bool) (string, int64) {
	t.Helper()
	token, generation, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim: token=%q err=%v", token, err)
	}
	ageClaimHeartbeat(t, f, task, intentID)
	if n, err := task.Store.ResetRunningIntents(); err != nil || n != 1 {
		t.Fatalf("sweep: reclaimed=%d err=%v", n, err)
	}
	if reClaim {
		if other, _, err := task.Store.ClaimIntentToken(intentID, "work#2"); err != nil || other == "" {
			t.Fatalf("re-claim: token=%q err=%v", other, err)
		}
	}
	return token, generation
}

// ageClaimHeartbeat moves the intent's last heartbeat into the past on the
// database clock the expiry check uses, so the next sweep reclaims it.
func ageClaimHeartbeat(t *testing.T, f *targetScopeFixture, task *Task, intentID int64) {
	t.Helper()
	if _, err := f.m.pg.Exec(`UPDATE exploration_nodes SET last_heartbeat_at = now() - $2 * INTERVAL '1 second' WHERE id=$1`,
		intentID, (db.IntentClaimTTL + time.Second).Seconds()); err != nil {
		t.Fatal(err)
	}
}

// runClaimLostIntent runs one intent to a completed stop whose claim was lost:
// the run carries a superseded token and a claimedAt old enough that the lease
// timer (IntentClaimTTL - interval) cancels the run ~5s in, while the provider
// still holds the model call. It returns the intent's state afterwards.
func runClaimLostIntent(t *testing.T, f *targetScopeFixture, task *Task, intentID int64, token string, generation int64) string {
	t.Helper()
	return runClaimLostIntentNamed(t, f, task, intentID, "work#1", token, generation, "", "")
}

// runClaimLostIntentNamed is runClaimLostIntent with the run's worker name and
// chat input: the detached human-message path runs as "chat" through
// ExecuteWithMessage, and the settle CAS matches on the worker name, so the
// test must drive the same name the real caller settles under.
func runClaimLostIntentNamed(t *testing.T, f *targetScopeFixture, task *Task, intentID int64, name, token string, generation int64, requestID, message string) string {
	t.Helper()
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent=%v err=%v", intent, err)
	}
	worker := agent.NewWorker(claimLostProvider{}, "test-model", f.m.dir, nil, 0, 20)
	if !f.e.beginTaskOperation(task.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	f.e.runIntent(context.Background(), task, name, worker, intent, "superseded-"+token, generation, time.Now().Add(-70*time.Second), requestID, message)
	f.e.decInflight(task.ID)

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("intent=%v err=%v", got, err)
	}
	return got.State
}

// A completed run whose claim was swept back to 'open' without a newer claim
// keeps its result: the engine settles the intent against the swept state
// instead of discarding it, so the planner is woken with the finished intent
// and the intent is not executed again from scratch (#1195).
func TestClaimLostCompletedRunKeepsResult(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, generation := sweepClaimedIntent(t, f, task, intentID, false)

	if state := runClaimLostIntent(t, f, task, intentID, token, generation); state != "done" {
		t.Fatalf("intent state=%q after the completed run lost its claim, want done", state)
	}
}

// The same completed run, but a newer claim already took the swept intent
// over: the CAS against the swept state matches nothing, so the result stays
// void and the new claimer's running claim is left untouched (#1195).
func TestClaimLostCompletedRunYieldsToNewClaim(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, generation := sweepClaimedIntent(t, f, task, intentID, true)

	if state := runClaimLostIntent(t, f, task, intentID, token, generation); state != "running" {
		t.Fatalf("intent state=%q after the completed run lost its claim to work#2, want the new claim's running", state)
	}
}

// A newer claim under the SAME owner label fences the settle even after that
// claim was swept back to open: two engines sharing one database both name
// their slot work#1, so the swept row looks identical to one never reclaimed
// (open, no token, owner work#1) — but its claim_generation has moved past the
// settling run's, and the CAS matches nothing. The re-claim keeps its recovery
// opportunity instead of the stale result closing it.
func TestClaimLostCompletedRunYieldsToSameOwnerReclaim(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, generation := sweepClaimedIntent(t, f, task, intentID, false)

	// A second engine's work#1 takes the swept intent over, and that claim is
	// swept back to open too before the first run settles.
	if other, _, err := task.Store.ClaimIntentToken(intentID, "work#1"); err != nil || other == "" {
		t.Fatalf("same-owner re-claim: token=%q err=%v", other, err)
	}
	ageClaimHeartbeat(t, f, task, intentID)
	if n, err := task.Store.ResetRunningIntents(); err != nil || n != 1 {
		t.Fatalf("re-sweep: reclaimed=%d err=%v", n, err)
	}

	if state := runClaimLostIntent(t, f, task, intentID, token, generation); state != "open" {
		t.Fatalf("intent state=%q after the completed run lost its claim to a same-owner re-claim, want the intent left open on the frontier", state)
	}
}

// A completed run whose claim was swept keeps its result only while the result
// itself is stored: if the result activity could not be stored (here: every
// result insert into THIS exploration's activity fails a CHECK constraint, so
// the run's result activity id never lands), settling done would take the
// intent off the frontier with no stored output — and a done intent is not
// reopened by an ordinary rerun. The run discards instead: the swept intent
// stays open for its next claimer to resume from the transcript and republish
// the result.
// The constraint is scoped to the fixture's exploration: the server tests share
// one package database, and an unrelated kind='result' row left behind by an
// earlier test would otherwise make PostgreSQL reject the constraint while it
// validates existing rows, before the claim-loss case ever runs.
func TestClaimLostCompletedRunWithoutStoredResultStaysRecoverable(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, generation := sweepClaimedIntent(t, f, task, intentID, false)

	// The id is interpolated, not a $1 parameter: pgx's extended protocol
	// rejects parameters in this ALTER TABLE's CHECK expression.
	if _, err := f.m.pg.Exec(fmt.Sprintf(`ALTER TABLE activity ADD CONSTRAINT test_drop_results CHECK (exploration_id <> %d OR kind <> 'result')`, task.Store.ID())); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.m.pg.Exec(`ALTER TABLE activity DROP CONSTRAINT test_drop_results`); err != nil {
			t.Errorf("drop constraint: %v", err)
		}
	})

	if state := runClaimLostIntent(t, f, task, intentID, token, generation); state != "open" {
		t.Fatalf("intent state=%q after the completed run lost its claim with no stored result, want it left open for a rerun", state)
	}
}

// The human-message path resumes a paused intent as a detached "chat" run, and
// the paused claim persists "chat" as the row's owner (ClaimPausedIntentToken).
// When that run's claim is swept back to open without a successor, a completed
// chat run can still settle its result against the swept state: the CAS matches
// the persisted owner + the run's own claim generation. Before the owner write
// the swept row kept the pre-pause pool owner, so the chat run's settle matched
// nothing and its result was discarded even though no successor had taken over.
func TestClaimLostDetachedChatRunKeepsResult(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	// A pool worker claimed the intent and paused it: the row's owner is the
	// reusable work#1 slot label.
	poolToken, _, err := task.Store.ClaimIntentToken(intentID, "work#1")
	if err != nil || poolToken == "" {
		t.Fatalf("pool claim: token=%q err=%v", poolToken, err)
	}
	if err := task.Store.SettleIntentClaim(intentID, poolToken, "paused"); err != nil {
		t.Fatal(err)
	}
	// The human-message path resumes it as a detached chat claim.
	chatToken, chatGeneration, err := task.Store.ClaimPausedIntentToken(intentID, "chat")
	if err != nil || chatToken == "" {
		t.Fatalf("chat claim: token=%q err=%v", chatToken, err)
	}
	// The chat claim expires and is swept back to open; no successor takes over.
	ageClaimHeartbeat(t, f, task, intentID)
	if n, err := task.Store.ResetRunningIntents(); err != nil || n != 1 {
		t.Fatalf("sweep: reclaimed=%d err=%v", n, err)
	}
	// The completed chat run keeps its result: its settle matches the owner and
	// generation of its own (swept) claim, not the pre-pause pool slot.
	if state := runClaimLostIntentNamed(t, f, task, intentID, "chat", chatToken, chatGeneration, "req-chat-1", "keep probing"); state != "done" {
		t.Fatalf("intent state=%q after the detached chat run lost its claim, want done", state)
	}
}

// pausingClaimLostProvider behaves like claimLostProvider but pauses the task
// when the claim-loss cancellation lands, before it completes: the run's
// settlement then sees the pause. With resume, it also resumes the task —
// clearing the engine's paused flag — so the settlement can only catch the
// pause through the cancellation this run's execution context retains.
type pausingClaimLostProvider struct {
	e      *Engine
	t      *Task
	resume bool
}

func (p pausingClaimLostProvider) Stream(ctx context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		select {
		case <-ctx.Done():
			p.e.Pause(p.t.ID, agent.AbortPausedByUser)
			if p.resume {
				p.e.Resume(p.t)
			}
		case <-time.After(30 * time.Second):
			panic("pausingClaimLostProvider: the run context was never cancelled")
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "probe finished"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
	}
}

func (p pausingClaimLostProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// A task pause that lands after the claim-loss cancel keeps the pause rule: the
// completed run does not settle the swept intent, which stays open for resume.
// SettleIntentUnclaimed checks only the intent row, so without this the run
// would close done/exhausted under a paused task; the normal completion path
// rolls the intent back to open on pause too, and this keeps the two consistent
// (and matches the pre-PR behavior of the claim-loss path).
func TestClaimLostCompletedRunYieldsToTaskPause(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, generation := sweepClaimedIntent(t, f, task, intentID, false)

	if state := runClaimLostIntentWith(t, f, task, intentID, pausingClaimLostProvider{f.e, task, false}, token, generation); state != "open" {
		t.Fatalf("intent state=%q after the completed run lost its claim during a pause, want it left open for resume", state)
	}
}

// The pause decision is retained by this run's execution context even after the
// task is resumed: Resume clears the engine's paused flag, but the cancellation
// that stopped the run still carries the pause cause, and the normal completion
// branch's taskExecutionPaused check catches it. Without checking that retained
// cause, the resumed task's settled intent would close done instead of staying
// available for resumed execution.
func TestClaimLostCompletedRunYieldsToPauseThenResume(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "probe the estate"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	token, generation := sweepClaimedIntent(t, f, task, intentID, false)

	if state := runClaimLostIntentWith(t, f, task, intentID, pausingClaimLostProvider{f.e, task, true}, token, generation); state != "open" {
		t.Fatalf("intent state=%q after the completed run lost its claim following a pause+resume, want it left open for resume", state)
	}
}

// runClaimLostIntentWith drives one intent to a completed stop whose claim was
// lost, using the given provider (it blocks until the lease timer cancels the
// run, so the provider can pause/resume the task mid-flight). It returns the
// intent's state afterwards.
func runClaimLostIntentWith(t *testing.T, f *targetScopeFixture, task *Task, intentID int64, provider llm.Provider, token string, generation int64) string {
	t.Helper()
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent=%v err=%v", intent, err)
	}
	worker := agent.NewWorker(provider, "test-model", f.m.dir, nil, 0, 20)
	if !f.e.beginTaskOperation(task.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	f.e.runIntent(context.Background(), task, "work#1", worker, intent, "superseded-"+token, generation, time.Now().Add(-70*time.Second), "", "")
	f.e.decInflight(task.ID)

	got, err := task.Store.GetNode(intentID)
	if err != nil || got == nil {
		t.Fatalf("intent=%v err=%v", got, err)
	}
	return got.State
}
