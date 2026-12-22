package server

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type recordingSandboxClient struct {
	mu          sync.Mutex
	health      sandbox.HealthResponse
	deleted     []string
	onDel       func(taskID string)
	healthCalls int
	deleteErr   error
}

func (c *recordingSandboxClient) Health(context.Context) (sandbox.HealthResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.healthCalls++
	return c.health, nil
}

func (c *recordingSandboxClient) healthCallCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.healthCalls
}

func (c *recordingSandboxClient) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (c *recordingSandboxClient) CancelExec(context.Context, string, string) error { return nil }

func (c *recordingSandboxClient) Kill(context.Context, string) (sandbox.KillResponse, error) {
	return sandbox.KillResponse{}, nil
}

func (c *recordingSandboxClient) Delete(_ context.Context, taskID string) (sandbox.DeleteResponse, error) {
	c.mu.Lock()
	c.deleted = append(c.deleted, taskID)
	cb := c.onDel
	derr := c.deleteErr
	c.mu.Unlock()
	if cb != nil {
		cb(taskID)
	}
	if derr != nil {
		return sandbox.DeleteResponse{}, derr
	}
	return sandbox.DeleteResponse{Deleted: true}, nil
}

func (c *recordingSandboxClient) deletedIDs() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.deleted...)
}

func newTestTaskHandle(id, status string) *Task {
	t := &Task{ID: id}
	t.updateLifecycle(func(s *taskLifecycleState) {
		s.Status = status
	})
	return t
}

func TestReleaseFinishedTaskSandboxWaitsAndSkipsRevivedOrBusy(t *testing.T) {
	origQuiet := finishedSandboxQuietWait
	finishedSandboxQuietWait = 200 * time.Millisecond
	t.Cleanup(func() { finishedSandboxQuietWait = origQuiet })

	doneTask := newTestTaskHandle("10", "done")
	revivedTask := newTestTaskHandle("11", "done")
	m := &Manager{
		tasks: map[string]*Task{
			"10": doneTask,
			"11": revivedTask,
		},
	}
	client := &recordingSandboxClient{}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{"10": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	// Start release while chat is busy: must wait until chat clears.
	s.releaseFinishedTaskSandbox("10")
	time.Sleep(30 * time.Millisecond)
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("deleted while chat still busy: %v", got)
	}
	s.chatMu.Lock()
	delete(s.chatBusy, "10")
	s.chatMu.Unlock()
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "10" {
		t.Fatalf("expected task 10 deleted once quiet, got %v", got)
	}

	// Reviving a task before quiescent completion must skip deletion.
	s.chatMu.Lock()
	s.chatBusy["11"] = true
	s.chatMu.Unlock()
	s.releaseFinishedTaskSandbox("11")
	time.Sleep(25 * time.Millisecond)
	revivedTask.updateLifecycle(func(st *taskLifecycleState) { st.Status = "running" })
	s.chatMu.Lock()
	delete(s.chatBusy, "11")
	s.chatMu.Unlock()
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 1 {
		t.Fatalf("revived task 11 must not be deleted, got %v", got)
	}
}

func TestReapStaleSandboxesRechecksBeforeEachDeleteAndSkipsRetest(t *testing.T) {
	origRetry := staleSandboxHealthRetryDelay
	staleSandboxHealthRetryDelay = time.Millisecond
	t.Cleanup(func() { staleSandboxHealthRetryDelay = origRetry })

	t1 := newTestTaskHandle("1", "done")
	t2 := newTestTaskHandle("2", "done")
	t3 := newTestTaskHandle("3", "running")
	m := &Manager{
		tasks: map[string]*Task{
			"1": t1,
			"2": t2,
			"3": t3,
		},
	}
	client := &recordingSandboxClient{
		health: sandbox.HealthResponse{
			OK:      true,
			Docker:  true,
			Workers: 4,
			TaskIDs: []string{"1", "2", "3", "retest-9"},
		},
		onDel: func(taskID string) {
			// Simulate operator reviving task 2 while task 1 is being deleted.
			if taskID == "1" {
				t2.updateLifecycle(func(st *taskLifecycleState) { st.Status = "running" })
			}
		},
	}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	s.reapStaleSandboxes(context.Background())
	got := client.deletedIDs()
	if len(got) != 1 || got[0] != "1" {
		t.Fatalf("expected only task 1 deleted (skipping revived 2, live 3, and retest-9), got %v", got)
	}
}

func TestFinishTaskChatReapsAlreadyTerminalTask(t *testing.T) {
	doneTask := newTestTaskHandle("25", "done")
	m := &Manager{
		tasks: map[string]*Task{"25": doneTask},
	}
	client := &recordingSandboxClient{}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{"25": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	_, cancel := context.WithCancelCause(context.Background())
	s.finishTaskChat("25", cancel)
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "25" {
		t.Fatalf("expected post-terminal chat cleanup to delete task 25, got %v", got)
	}
}

func TestReapIdlePausedSandboxAfterGrace(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = 0
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("20", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{"20": pausedTask}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, TaskIDs: []string{"20"}}}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted on first observation before grace: %v", got)
	}
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "20" {
		t.Fatalf("expected idle paused task 20 deleted after grace, got %v", got)
	}
}

func TestReapIdlePausedSandboxSkipsBusyQueuedRevivedAndNonNumeric(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = 0
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("21", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	queuedTask := newTestTaskHandle("22", "running")
	queuedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true; s.Queued = true })
	chatTask := newTestTaskHandle("23", "running")
	chatTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	runningTask := newTestTaskHandle("24", "running")
	revivedTask := newTestTaskHandle("25", "running")
	revivedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{
		"21": pausedTask, "22": queuedTask, "23": chatTask, "24": runningTask, "25": revivedTask,
	}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{
		OK: true, Docker: true,
		TaskIDs: []string{"21", "22", "23", "24", "25", "retest-9"},
	}}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{"23": true},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	s.reapStaleSandboxes(context.Background())
	revivedTask.updateLifecycle(func(st *taskLifecycleState) { st.Paused = false; st.Status = "running" })
	s.reapStaleSandboxes(context.Background())
	got := client.deletedIDs()
	if len(got) != 1 || got[0] != "21" {
		t.Fatalf("expected only idle paused task 21 deleted, got %v", got)
	}
}

func TestReapIdlePausedSandboxNonZeroGraceAndActivityReset(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = time.Hour
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("26", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{"26": pausedTask}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, TaskIDs: []string{"26"}}}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	s.engine.SetActivityHook(func(taskID string) { s.clearPausedSandboxSeen(taskID) })

	s.reapStaleSandboxes(context.Background())
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted before nonzero grace elapsed: %v", got)
	}
	if _, ok := s.pausedSandboxSeen.Load("26"); !ok {
		t.Fatal("paused sandbox idle tracking missing after first sweep")
	}

	// Engine activity must reset the idle clock and block deletion while the LLM
	// call is active; after it ends, a new grace window begins.
	s.engine.BeginLLMCall("26")
	if _, ok := s.pausedSandboxSeen.Load("26"); ok {
		t.Fatal("engine activity did not reset paused sandbox idle tracking")
	}
	s.pausedSandboxSeen.Store("26", time.Now().Add(-2*pausedSandboxIdleWait))
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted during active LLM call: %v", got)
	}
	s.engine.EndLLMCall("26")
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("paused sandbox deleted right after LLM call without fresh grace: %v", got)
	}

	s.pausedSandboxSeen.Store("26", time.Now().Add(-2*pausedSandboxIdleWait))
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "26" {
		t.Fatalf("expected idle paused task 26 deleted after grace, got %v", got)
	}
}

func TestReapSandboxHoldsTaskLockDuringDelete(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = 0
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("29", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{"29": pausedTask}}
	started := make(chan struct{})
	release := make(chan struct{})
	client := &recordingSandboxClient{
		health: sandbox.HealthResponse{OK: true, Docker: true, TaskIDs: []string{"29"}},
		onDel: func(string) {
			close(started)
			<-release
		},
	}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}

	s.reapStaleSandboxes(context.Background())
	reapDone := make(chan struct{})
	go func() {
		s.reapStaleSandboxes(context.Background())
		close(reapDone)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("reaper did not start Delete")
	}
	beginDone := make(chan bool, 1)
	go func() {
		ok := s.engine.beginTaskOperation("29")
		if ok {
			s.engine.decInflight("29")
		}
		beginDone <- ok
	}()
	select {
	case <-beginDone:
		t.Fatal("engine operation admitted while Delete was still blocked")
	case <-time.After(50 * time.Millisecond):
	}
	llmDone := make(chan struct{})
	go func() {
		s.engine.BeginLLMCall("29")
		s.engine.EndLLMCall("29")
		close(llmDone)
	}()
	select {
	case <-llmDone:
		t.Fatal("LLM call admitted while Delete was still blocked")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	select {
	case ok := <-beginDone:
		if !ok {
			t.Fatal("engine operation unexpectedly rejected after Delete completed")
		}
	case <-time.After(time.Second):
		t.Fatal("engine operation not admitted after Delete")
	}
	select {
	case <-llmDone:
	case <-time.After(time.Second):
		t.Fatal("LLM call not admitted after Delete")
	}
	<-reapDone
}

func TestSandboxLockCoversUnloadedTaskIDs(t *testing.T) {
	m := &Manager{tasks: map[string]*Task{}}
	s := &Server{m: m}
	unlock := s.lockTaskSandbox("77")
	acquired := make(chan struct{})
	done := make(chan struct{})
	go func() {
		unlock2 := s.lockTaskSandbox("77")
		close(acquired)
		unlock2()
		close(done)
	}()
	select {
	case <-acquired:
		t.Fatal("second lock acquired while first still held")
	case <-time.After(50 * time.Millisecond):
	}
	unlock()
	select {
	case <-acquired:
	case <-time.After(time.Second):
		t.Fatal("lock not released for unloaded task id")
	}
	<-done
	m.sandboxLockMu.Lock()
	remaining := len(m.sandboxLocks)
	m.sandboxLockMu.Unlock()
	if remaining != 0 {
		t.Fatalf("sandbox lock registry retained %d idle entries", remaining)
	}
}

func TestSweepDuringPendingAdmissionPreservesPausedSandboxGrace(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = time.Hour
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("32", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{"32": pausedTask}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, TaskIDs: []string{"32"}}}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	old := time.Now().Add(-2 * pausedSandboxIdleWait)
	s.pausedSandboxSeen.Store("32", old)

	// Simulate an admission that passed beginTaskOperation but has not yet
	// validated/committed. A sweep during this window must not clear the timer.
	if !s.engine.beginTaskOperation("32") {
		t.Fatal("beginTaskOperation rejected")
	}
	s.reapStaleSandboxes(context.Background())
	got, ok := s.pausedSandboxSeen.Load("32")
	if !ok {
		t.Fatal("sweep cleared paused sandbox clock during pending admission")
	}
	if gotTime, ok := got.(time.Time); !ok || !gotTime.Equal(old) {
		t.Fatalf("sweep changed paused sandbox clock during pending admission: %v -> %v", old, got)
	}
	if deleted := client.deletedIDs(); len(deleted) != 0 {
		t.Fatalf("sandbox deleted during pending admission: %v", deleted)
	}

	// Reject the admission (no state commit), then a sweep may retire the
	// sandbox that has remained idle past its original grace window.
	s.engine.decInflight("32")
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 1 || got[0] != "32" {
		t.Fatalf("expected preserved-grace task 32 to be reaped after rejection, got %v", got)
	}
}

func TestPausedReapHelperDuringPendingAdmissionPreservesGrace(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = time.Hour
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("33", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{"33": pausedTask}}
	client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, TaskIDs: []string{"33"}}}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	old := time.Now().Add(-2 * pausedSandboxIdleWait)
	s.pausedSandboxSeen.Store("33", old)
	if !s.engine.beginTaskOperation("33") {
		t.Fatal("beginTaskOperation rejected")
	}

	// This is the locked inner path. It must preserve the timestamp while the
	// pending operation keeps the paused task transiently non-reapable.
	s.reapPausedSandboxIfIdle(context.Background(), "33")
	got, ok := s.pausedSandboxSeen.Load("33")
	if !ok {
		t.Fatal("locked paused reap cleared grace during pending admission")
	}
	if gotTime, ok := got.(time.Time); !ok || !gotTime.Equal(old) {
		t.Fatalf("locked paused reap changed grace: %v -> %v", old, got)
	}
	if deleted := client.deletedIDs(); len(deleted) != 0 {
		t.Fatalf("sandbox deleted during pending admission: %v", deleted)
	}

	s.engine.decInflight("33")
	s.reapPausedSandboxIfIdle(context.Background(), "33")
	if deleted := client.deletedIDs(); len(deleted) != 1 || deleted[0] != "33" {
		t.Fatalf("expected task 33 reaped after pending admission ended, got %v", deleted)
	}
}

func TestFailedPausedDeletePreservesGraceForRetry(t *testing.T) {
	origWait := pausedSandboxIdleWait
	pausedSandboxIdleWait = time.Hour
	t.Cleanup(func() { pausedSandboxIdleWait = origWait })

	pausedTask := newTestTaskHandle("34", "running")
	pausedTask.updateLifecycle(func(s *taskLifecycleState) { s.Paused = true })
	m := &Manager{tasks: map[string]*Task{"34": pausedTask}}
	client := &recordingSandboxClient{
		health:    sandbox.HealthResponse{OK: true, Docker: true, TaskIDs: []string{"34"}},
		deleteErr: errors.New("runner transient failure"),
	}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	old := time.Now().Add(-2 * pausedSandboxIdleWait)
	s.pausedSandboxSeen.Store("34", old)

	s.reapStaleSandboxes(context.Background())
	got, ok := s.pausedSandboxSeen.Load("34")
	if !ok {
		t.Fatal("failed Delete cleared paused grace timestamp")
	}
	if gotTime, ok := got.(time.Time); !ok || !gotTime.Equal(old) {
		t.Fatalf("failed Delete changed grace: %v -> %v", old, got)
	}

	client.mu.Lock()
	client.deleteErr = nil
	client.mu.Unlock()
	s.reapStaleSandboxes(context.Background())
	if got := client.deletedIDs(); len(got) != 2 || got[0] != "34" || got[1] != "34" {
		t.Fatalf("expected retry of task 34 after transient failure, got %v", got)
	}
}

func TestFailedResumeDoesNotResetPausedSandboxGrace(t *testing.T) {
	task := newTestTaskHandle("31", "running")
	task.updateLifecycle(func(s *taskLifecycleState) {
		s.Paused = true
		s.FirstRunAt = 123
	})
	m := &Manager{tasks: map[string]*Task{"31": task}}
	s := &Server{
		ctx:         context.Background(),
		m:           m,
		engine:      NewEngine(m),
		chatBusy:    map[string]bool{},
		chatCancel:  map[string]context.CancelCauseFunc{},
		sandboxMode: sandbox.ModeRequired,
	}
	s.engine.SetActivityHook(func(taskID string) { s.clearPausedSandboxSeen(taskID) })
	old := time.Now().Add(-2 * pausedSandboxIdleWait)
	s.pausedSandboxSeen.Store("31", old)
	s.engine.settling.Store("31", true)
	t.Cleanup(func() { s.engine.settling.Delete("31") })

	if _, err := s.admitTaskWhen(task, "resume", true, false); err == nil {
		t.Fatal("expected settling admission to be rejected")
	}
	got, ok := s.pausedSandboxSeen.Load("31")
	if !ok {
		t.Fatal("failed resume cleared paused sandbox idle timestamp")
	}
	if gotTime, ok := got.(time.Time); !ok || !gotTime.Equal(old) {
		t.Fatalf("failed resume changed paused sandbox timestamp: %v -> %v", old, got)
	}
}

func TestStartStaleSandboxReapWithoutCancellableContextDoesOneSweep(t *testing.T) {
	for _, tc := range []struct {
		name string
		ctx  context.Context
	}{
		{name: "nil", ctx: nil},
		{name: "background", ctx: context.Background()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
			m := &Manager{tasks: map[string]*Task{}}
			s := &Server{
				ctx:           tc.ctx,
				m:             m,
				engine:        NewEngine(m),
				sandboxMode:   sandbox.ModeRequired,
				sandboxClient: client,
				chatBusy:      map[string]bool{},
				chatCancel:    map[string]context.CancelCauseFunc{},
			}
			s.startStaleSandboxReap()
			done := make(chan struct{})
			go func() {
				s.conversationWG.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("one-shot reaper sweep blocked server shutdown")
			}
			if calls := client.healthCallCount(); calls != 1 {
				t.Fatalf("non-cancellable-context reaper health calls=%d, want exactly 1", calls)
			}
		})
	}
}

func TestStartStaleSandboxReapRunsPeriodically(t *testing.T) {
	origInterval := staleSandboxReapInterval
	staleSandboxReapInterval = 10 * time.Millisecond
	t.Cleanup(func() { staleSandboxReapInterval = origInterval })

	client := &recordingSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{tasks: map[string]*Task{}}
	s := &Server{
		ctx:           ctx,
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeRequired,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	s.startStaleSandboxReap()
	deadline := time.Now().Add(2 * time.Second)
	for client.healthCallCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	s.conversationWG.Wait()
	if calls := client.healthCallCount(); calls < 2 {
		t.Fatalf("periodic sandbox reap made %d health calls, want at least 2", calls)
	}
}

func TestReleaseFinishedTaskSandboxNoopInOffMode(t *testing.T) {
	doneTask := newTestTaskHandle("30", "done")
	m := &Manager{tasks: map[string]*Task{"30": doneTask}}
	client := &recordingSandboxClient{}
	s := &Server{
		ctx:           context.Background(),
		m:             m,
		engine:        NewEngine(m),
		sandboxMode:   sandbox.ModeOff,
		sandboxClient: client,
		chatBusy:      map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
	}
	s.releaseFinishedTaskSandbox("30")
	s.conversationWG.Wait()
	if got := client.deletedIDs(); len(got) != 0 {
		t.Fatalf("off mode must not call runner Delete, got %v", got)
	}
}
