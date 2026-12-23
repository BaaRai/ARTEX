package server

import (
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
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "", false, false); err != nil {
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
