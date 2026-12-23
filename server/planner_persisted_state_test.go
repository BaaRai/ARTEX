package server

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// A task paused (or queued, or finished) directly in the database, the
// emergency stop from #2035, must not keep getting planning rounds from a
// process whose in-memory lifecycle and engine pause barrier never saw the
// change. The planner gate has to consult the persisted task state, not only
// the in-memory copies. Needs PostgreSQL (ARTEX_PG_DSN); skipped without it.
func TestPlannerRespectsPersistedTaskState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate string
	}{
		{"paused in db", `UPDATE tasks SET paused=true WHERE id=$1`},
		{"queued in db", `UPDATE tasks SET queued=true WHERE id=$1`},
		{"terminal in db", `UPDATE tasks SET status='done' WHERE id=$1`},
		{"paused status in db", `UPDATE tasks SET status='paused' WHERE id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, task, e := planningLoopFixture(t)
			// Persist the stop behind the running process's back: no engine
			// pause barrier, no lifecycle update.
			if _, err := m.pg.Exec(tc.mutate, mustTaskID(t, task.ID)); err != nil {
				t.Fatal(err)
			}
			if e.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
				t.Fatal("fixture premise broken: in-memory state already knows about the stop")
			}
			provider := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
				return planningText("No step generated."), "end_turn", nil
			}}
			p := agent.NewPlanner(provider, "fixture", t.TempDir(), nil, 100000, 4)
			p.SetNonStreaming(func() bool { return true })
			w, _ := fixtureWorker(t)
			e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
			e.Run(t.Context(), task)
			task.Notify()
			time.Sleep(400 * time.Millisecond)
			e.StopTask(task.ID)
			if provider.calls.Load() != 0 {
				t.Fatalf("planner ran %d rounds for a task stopped in the database", provider.calls.Load())
			}
		})
	}
}

// The persisted-state mirror must be serialized with admission and resume
// through Manager.taskStateMu, the lock every lifecycle write commits under.
// Without it the gate can read a paused row, a resume can then clear the
// database, the lifecycle and the engine barrier, and the gate finally
// applies its stale observation and reinstates the pause in memory. Later
// gates return on the in-memory flags before ever re-reading the database,
// so a successful resume would leave the task stuck paused.
func TestPlanningBlockedMirrorSerializedWithAdmission(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	// Hold the lifecycle write lock the way an in-flight admission does. The
	// gate must not read and mirror persisted state until it is released.
	m.taskStateMu.Lock()
	done := make(chan bool, 1)
	go func() { done <- e.planningBlocked(t.Context(), task) }()
	select {
	case <-done:
		m.taskStateMu.Unlock()
		t.Fatal("planningBlocked mirrored persisted state while taskStateMu was held")
	case <-time.After(300 * time.Millisecond):
	}
	m.taskStateMu.Unlock()
	if blocked := <-done; !blocked {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !e.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("persisted pause was not mirrored into the engine barrier and lifecycle")
	}
	// A resume after the mirror must leave the task runnable: admission
	// clears the row and lifecycle, Resume clears the engine barrier, and
	// the next gate must not resurrect the pause.
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "", false, false, true); err != nil {
		t.Fatal(err)
	}
	e.Resume(task)
	if e.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
		t.Fatal("resume left the task paused in memory")
	}
	if e.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked still blocks after a successful resume")
	}
}

// Mirroring a persisted queue hold must carry queued_at with it. A running
// task has QueuedAt 0 in memory, and reconcileConcurrency falls back to
// creation time for a zero QueuedAt, so a task queued in the database would
// jump ahead of tasks that queued earlier.
func TestPlanningBlockedMirrorsQueuedAt(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	queuedAt := time.Date(2026, 12, 23, 10, 0, 0, 123456000, time.UTC)
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=$2 WHERE id=$1`, mustTaskID(t, task.ID), queuedAt); err != nil {
		t.Fatal(err)
	}
	if !e.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task queued in the database")
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Queued {
		t.Fatal("persisted queue hold was not mirrored into the lifecycle")
	}
	if lifecycle.QueuedAt != queuedAt.UnixNano() {
		t.Fatalf("mirrored QueuedAt = %d, want %d", lifecycle.QueuedAt, queuedAt.UnixNano())
	}
}

// Mirroring an out-of-band DB pause must run the same cleanup as an operator
// Pause: cancel the live execution context, kill local task processes and
// cancel the chat turn. Mirroring only the barrier and lifecycle flag left
// workers running and made a later operator Pause return "already paused"
// before any cleanup ran.
func TestPlanningBlockedMirrorPauseCancelsLiveExecution(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := s.engine.execContextFor(t.Context(), task.ID)
	chatCtx, cancelChat := context.WithCancelCause(context.Background())
	defer cancelChat(context.Canceled)
	s.chatCancel[task.ID] = cancelChat
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored DB pause did not cancel the live execution context")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored DB pause ran local cleanup %d times, want 1", cleanups.Load())
	}
	if chatCtx.Err() == nil {
		t.Fatal("mirrored DB pause did not cancel the chat turn")
	}
	if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("persisted pause was not mirrored into the engine barrier and lifecycle")
	}
}

// When the cleanup behind a mirrored DB pause fails, the failure must be
// recorded the way an operator Pause records it, so a later operator Pause
// retries the cleanup instead of returning "already paused".
func TestPlanningBlockedMirrorPauseCleanupFailureAllowsPauseRetry(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	survived := errors.New("fixture: local cleanup incomplete")
	s.engine.localCleanup = func(string, ExecPrivilege) error { return survived }
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task paused in the database")
	}
	if !task.localPauseIncomplete {
		t.Fatal("failed cleanup behind a mirrored DB pause was not recorded as incomplete")
	}
	var cleanups atomic.Int32
	s.engine.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	result, err := s.applyTaskControl(task, "pause")
	if err != nil || !result.Paused {
		t.Fatalf("operator Pause after mirrored pause with failed cleanup: result=%+v err=%v", result, err)
	}
	if cleanups.Load() != 1 {
		t.Fatalf("operator Pause retry ran local cleanup %d times, want 1", cleanups.Load())
	}
	if task.localPauseIncomplete {
		t.Fatal("successful Pause retry left the incomplete cleanup record in place")
	}
}

// Mirroring a DB-only queue hold on an already-running task must stop its
// workers before the freed scheduler slot can be reused: install the engine
// barrier so worker loops stop claiming, cancel the live execution context
// and run local cleanup, exactly like the in-process enqueue paths.
func TestPlanningBlockedMirrorQueueBarsLiveWorkers(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	var cleanups atomic.Int32
	e.localCleanup = func(string, ExecPrivilege) error {
		cleanups.Add(1)
		return nil
	}
	execCtx := e.execContextFor(t.Context(), task.ID)
	if _, err := m.pg.Exec(`UPDATE tasks SET queued=true, queued_at=now() WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !e.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task queued in the database")
	}
	if !task.lifecycleSnapshot().Queued {
		t.Fatal("persisted queue hold was not mirrored into the lifecycle")
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("mirrored queue hold did not install the engine barrier, workers can keep claiming")
	}
	if execCtx.Err() == nil {
		t.Fatal("mirrored queue hold did not cancel the live execution context")
	}
	if cleanups.Load() != 1 {
		t.Fatalf("mirrored queue hold ran local cleanup %d times, want 1", cleanups.Load())
	}
	s := &Server{m: m, engine: e}
	if s.occupiesConcurrencySlot(task) {
		t.Fatal("mirrored queued task still occupies a concurrency slot")
	}
}

// Automatic dequeue must not overwrite a newer DB-only pause: admission
// writes paused=false, so it has to refuse when the persisted row is paused
// and this process never knew the task was paused.
func TestReconcileDequeueDoesNotOverwritePersistedPause(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(task.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	// A newer pause recorded only in the database, after the queue hold.
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	var paused, queued bool
	if err := m.pg.QueryRow(`SELECT paused, queued FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&paused, &queued); err != nil {
		t.Fatal(err)
	}
	if !paused || !queued {
		t.Fatalf("automatic dequeue overwrote the persisted pause: paused=%v queued=%v, want both true", paused, queued)
	}
	if !task.lifecycleSnapshot().Queued {
		t.Fatal("task left the in-memory queue despite the persisted pause")
	}
}

// A persisted status='paused' must be mirrored into the in-memory Status so
// operator Resume admission compares against the stored value and can clear
// it back to running.
func TestResumeClearsPersistedPausedStatus(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET status='paused' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if !s.engine.planningBlocked(t.Context(), task) {
		t.Fatal("planningBlocked allowed planning for a task with persisted status paused")
	}
	if got := task.lifecycleSnapshot().Status; got != "paused" {
		t.Fatalf("mirrored in-memory Status = %q, want %q", got, "paused")
	}
	result, err := s.applyTaskControl(task, "resume")
	if err != nil {
		t.Fatalf("operator Resume after mirrored status paused: %v", err)
	}
	if result.Queued || result.Status != "running" {
		t.Fatalf("resume result = %+v, want running and not queued", result)
	}
	var status string
	var paused bool
	if err := m.pg.QueryRow(`SELECT status, paused FROM tasks WHERE id=$1`, mustTaskID(t, task.ID)).Scan(&status, &paused); err != nil {
		t.Fatal(err)
	}
	if status != "running" || paused {
		t.Fatalf("persisted state after resume: status=%q paused=%v, want running and false", status, paused)
	}
	if s.engine.IsPaused(task.ID) || task.lifecycleSnapshot().Paused {
		t.Fatal("resume left the task paused in memory")
	}
}

// Waiting for taskStateMu must observe task-context cancellation: a planner
// goroutine blocked behind another task's lifecycle write must not stall
// StopTask teardown until the lock frees.
func TestPlanningBlockedLockWaitObservesCancellation(t *testing.T) {
	m, task, e := planningLoopFixture(t)
	if _, err := m.pg.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	m.taskStateMu.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- e.planningBlocked(ctx, task) }()
	// Let the gate reach the lock wait, then cancel as StopTask would.
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case blocked := <-done:
		if !blocked {
			m.taskStateMu.Unlock()
			t.Fatal("planningBlocked allowed planning after its context was cancelled")
		}
	case <-time.After(2 * time.Second):
		m.taskStateMu.Unlock()
		<-done
		t.Fatal("planningBlocked stayed blocked on taskStateMu after context cancellation")
	}
	m.taskStateMu.Unlock()
	// The abandoned acquisition must release the lock once it lands, not
	// leak it: the next lifecycle write has to be able to proceed.
	acquired := make(chan struct{})
	go func() {
		m.taskStateMu.Lock()
		close(acquired)
		m.taskStateMu.Unlock()
	}()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled taskStateMu acquisition leaked the lock")
	}
}
