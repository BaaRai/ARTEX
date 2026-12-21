package server

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// A terminal task must release its planner/worker loops, and a later revive
// must be able to register fresh ones (E3).
func TestStopTaskLoopsCancelsAndAllowsRestart(t *testing.T) {
	e := NewEngine(nil)
	rt := e.registerTaskRoutines(context.Background(), "t1", 1)
	if rt == nil {
		t.Fatal("runtime was not registered")
	}
	e.started.Store("t1", true)

	e.StopTaskLoops("t1")

	if e.Started("t1") {
		t.Fatal("started marker survived the terminal stop")
	}
	if rt.ctx.Err() == nil {
		t.Fatal("runtime context was not cancelled")
	}
	e.runtimeMu.Lock()
	_, present := e.runtimes["t1"]
	e.runtimeMu.Unlock()
	if present {
		t.Fatal("runtime entry survived the terminal stop")
	}

	restarted := e.registerTaskRoutines(context.Background(), "t1", 1)
	if restarted == nil || restarted == rt || restarted.ctx.Err() != nil {
		t.Fatalf("restart after a terminal stop did not get a fresh runtime: %+v", restarted)
	}
	restarted.wg.Done()
	// Release the retired runtime too, so its shutdown reaper exits.
	rt.wg.Done()
}

// A runtime StopTaskLoops cancelled stays visible to shutdown tracking until
// its goroutines exit, without blocking the stop itself.
func TestStopTaskLoopsTracksRetiredRuntimeUntilGoroutinesExit(t *testing.T) {
	e := NewEngine(nil)
	rt := e.registerTaskRoutines(context.Background(), "t1", 1)
	e.StopTaskLoops("t1")

	e.runtimeMu.Lock()
	tracked := 0
	for _, cand := range e.retired {
		if cand == rt {
			tracked++
		}
	}
	e.runtimeMu.Unlock()
	if tracked != 1 {
		t.Fatalf("cancelled runtime is not tracked for shutdown: %v", e.retired)
	}
	// A revive registers a fresh runtime beside the retired one.
	restarted := e.registerTaskRoutines(context.Background(), "t1", 1)
	if restarted == nil || restarted == rt {
		t.Fatalf("revive did not register a fresh runtime: %+v", restarted)
	}
	// Once both goroutine sets exit, the retired entry is reaped.
	restarted.wg.Done()
	rt.wg.Done()
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		e.runtimeMu.Lock()
		left := len(e.retired)
		e.runtimeMu.Unlock()
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retired runtime was not reaped: %d left", left)
		}
	}
}

// Restored tasks must be re-admitted through the concurrency scheduler: with a
// cap of 2 and 3 restored running tasks, exactly 2 may start and the rest must
// be queued (the old restore path started every loop unconditionally).
func TestRestoreTaskRuntimesRespectsConcurrencyCap(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 2); err != nil {
		t.Fatal(err)
	}
	var tasks []*Task
	for i := 0; i < 3; i++ {
		task, err := m.CreateTask("restore admission", "restore under the cap", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks = append(tasks, task)
	}
	defer func() {
		for _, task := range tasks {
			_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		}
	}()

	s := newAdmissionTestServer(m, nil)
	s.restoreTaskRuntimes()
	defer func() {
		for _, task := range tasks {
			s.engine.StopTask(task.ID)
		}
	}()

	started, queued := 0, 0
	for _, task := range tasks {
		if s.engine.Started(task.ID) {
			started++
		}
		if task.lifecycleSnapshot().Queued {
			queued++
		}
	}
	// Count admission across all tasks in the manager so pre-existing tasks
	// holding slots are accounted for while still guaranteeing that queuing
	// every restored task fails this test.
	allStarted := 0
	for _, task := range m.List() {
		if s.engine.Started(task.ID) {
			allStarted++
		}
	}
	preStarted := allStarted - started
	wantStarted := min(len(tasks), max(0, 2-preStarted))
	if started != wantStarted || started > 2 || queued != len(tasks)-wantStarted || started+queued != len(tasks) {
		t.Fatalf("restore admission mismatch: allStarted=%d preStarted=%d started=%d wantStarted=%d queued=%d", allStarted, preStarted, started, wantStarted, queued)
	}
}
