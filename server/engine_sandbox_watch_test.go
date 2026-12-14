package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// newSandboxWatchFixture builds the minimal Server+Engine wiring used by
// ARTEX_SANDBOX=required production (New + WithSandbox), with a stub runner
// client standing in for artex-runner. Postgres-backed like the admission tests,
// because Engine.Run consults manager settings (worker count) on every start.
func newSandboxWatchFixture(t *testing.T) (*Server, *Manager, *stubSandboxClient) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
	// Mirror the production wiring (New in server.go): the ENGINE carries the
	// runner client/mode, and Engine.Run gates the loop on runner health.
	s.engine.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return new(agent.Planner), new(agent.Worker)
	})
	t.Cleanup(func() {
		cancel()
		dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dcancel()
		_ = s.engine.Wait(dctx)
		_ = m.Close()
	})
	return s, m, stub
}

// pauseTaskForWatch puts a task into the exact state the runner-outage paths
// leave behind: engine-paused with its loop not started, marked for auto-resume.
func startTaskRunnerDown(t *testing.T, s *Server, m *Manager, task *Task) {
	t.Helper()
	stub := s.sandboxClient.(*stubSandboxClient)
	stub.healthEr = sandbox.ErrRunnerUnavailable
	defer func() { stub.healthEr = nil }() // outage during the start attempt; back up afterwards
	s.engine.Run(s.ctx, task)
	if s.engine.Started(task.ID) {
		t.Fatalf("loop started although the runner was unavailable")
	}
	if !s.engine.IsPaused(task.ID) {
		t.Fatalf("task %s not paused after runner-down start", task.ID)
	}
	if _, ok := s.engine.sandboxAutoPausedTasks()[task.ID]; !ok {
		t.Fatalf("task %s not marked as sandbox auto-paused", task.ID)
	}
}

type watchCtxKey struct{}

func TestSandboxWatchAutoResumesWhenRunnerRecovers(t *testing.T) {
	s, m, _ := newSandboxWatchFixture(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("watch recovery", "auto resume drill", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	startTaskRunnerDown(t, s, m, task)

	// Runner comes back up: a single watchdog tick must resume the task, and
	// its loops run under the server context (side-question publisher and
	// the rest of what New wires into s.ctx), not the tick's.
	s.ctx = context.WithValue(s.ctx, watchCtxKey{}, "server")
	s.sandboxWatchTick(context.Background())
	s.engine.runtimeMu.Lock()
	rt := s.engine.runtimes[task.ID]
	s.engine.runtimeMu.Unlock()
	if rt == nil || rt.ctx.Value(watchCtxKey{}) != "server" {
		t.Fatalf("resumed loops do not run under the server context (runtime=%v)", rt != nil)
	}
	if s.engine.IsPaused(task.ID) {
		t.Fatalf("task %s still paused after runner recovery", task.ID)
	}
	if _, ok := s.engine.sandboxAutoPausedTasks()[task.ID]; ok {
		t.Fatalf("stale auto-pause mark left on task %s", task.ID)
	}
	if !s.engine.Started(task.ID) {
		t.Fatalf("planner/worker loops not restarted for task %s", task.ID)
	}
}

func TestSandboxWatchStaysPausedWhileRunnerStillDown(t *testing.T) {
	s, m, stub := newSandboxWatchFixture(t)
	task, err := m.CreateTask("watch still down", "no resume while down", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	startTaskRunnerDown(t, s, m, task)

	// Runner health regressed again (or never came back): tick must be a no-op.
	stub.healthEr = sandbox.ErrRunnerUnavailable
	s.sandboxWatchTick(context.Background())
	if !s.engine.IsPaused(task.ID) {
		t.Fatalf("task %s un-paused while runner still unavailable", task.ID)
	}
	if _, ok := s.engine.sandboxAutoPausedTasks()[task.ID]; !ok {
		t.Fatalf("auto-pause mark dropped while runner still unavailable")
	}
	if s.engine.Started(task.ID) {
		t.Fatal("loops started while runner still unavailable")
	}
}

func TestSandboxWatchNeverAutoResumesPersistedPause(t *testing.T) {
	s, m, stub := newSandboxWatchFixture(t)
	task, err := m.CreateTask("watch operator pause", "persisted pause wins", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	startTaskRunnerDown(t, s, m, task)
	// Operator then pauses through the persisted path (user/orchestrator intent).
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	// Startup restore (or opening the task) runs Run on the paused task while
	// the runner is still down: that must not make the pause watch-resumable.
	stub.mu.Lock()
	stub.healthEr = sandbox.ErrRunnerUnavailable
	stub.mu.Unlock()
	s.engine.Run(s.ctx, task)
	stub.mu.Lock()
	stub.healthEr = nil
	stub.mu.Unlock()

	s.sandboxWatchTick(context.Background())
	if !s.engine.IsPaused(task.ID) || !task.lifecycleSnapshot().Paused || s.engine.Started(task.ID) {
		t.Fatalf("persisted pause was overridden by the watchdog on task %s", task.ID)
	}
}

// A runner outage on a running task persists the pause (its deadline clock
// stops) and the watch lifts it through admission once the runner recovers.
func TestSandboxWatchResumesPersistedSandboxPause(t *testing.T) {
	s, m, _ := newSandboxWatchFixture(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("watch sandbox pause", "persisted outage pause", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s.engine.Run(s.ctx, task)
	s.pauseTaskForSandboxFailure(task.ID, sandbox.ErrRunnerUnavailable)
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("sandbox pause not persisted")
	}
	s.sandboxWatchTick(context.Background())
	if task.lifecycleSnapshot().Paused || s.engine.IsPaused(task.ID) || !s.engine.Started(task.ID) {
		t.Fatalf("watch did not resume the outage pause: lifecycle=%v engine=%v", task.lifecycleSnapshot().Paused, s.engine.IsPaused(task.ID))
	}
}

func TestSandboxWatchChurnGuardBlocksResumeStorm(t *testing.T) {
	s, m, stub := newSandboxWatchFixture(t)
	task, err := m.CreateTask("watch churn", "resume storm guard", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	stub.healthEr = sandbox.ErrRunnerUnavailable
	s.engine.Run(s.ctx, task)
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("expected paused after runner-down start")
	}
	// Runner recovered; only the churn guard may hold the resume now.
	stub.healthEr = nil

	// The watchdog already resumed this task three times inside the churn
	// window (runner flapping): a further resume must be skipped.
	now := time.Now()
	s.recordSandboxAutoResume(task.ID, now.Add(-1*time.Minute))
	s.recordSandboxAutoResume(task.ID, now.Add(-2*time.Minute))
	s.recordSandboxAutoResume(task.ID, now.Add(-3*time.Minute))

	s.sandboxWatchTick(context.Background())
	if !s.engine.IsPaused(task.ID) || s.engine.Started(task.ID) {
		t.Fatalf("churn guard did not block resume: paused=%v started=%v", s.engine.IsPaused(task.ID), s.engine.Started(task.ID))
	}
}

// The watch resumes through admission: at the concurrency limit the task is
// queued instead of over-admitted, and a task waiting in the FIFO queue is
// left to queue promotion.
func TestSandboxWatchResumesThroughAdmission(t *testing.T) {
	s, m, _ := newSandboxWatchFixture(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	holder, err := m.CreateTask("watch slot holder", "holds the only slot", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("watch admission", "queue behind the limit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()

	startTaskRunnerDown(t, s, m, task)
	s.sandboxWatchTick(context.Background())
	if s.engine.Started(task.ID) || !task.lifecycleSnapshot().Queued {
		t.Fatalf("watch bypassed the concurrency limit: started=%v queued=%v", s.engine.Started(task.ID), task.lifecycleSnapshot().Queued)
	}
	s.engine.markSandboxAutoPaused(task.ID)
	s.sandboxWatchTick(context.Background())
	if s.engine.Started(task.ID) || !task.lifecycleSnapshot().Queued || !s.engine.IsPaused(task.ID) {
		t.Fatalf("watch started a queued task: started=%v queued=%v", s.engine.Started(task.ID), task.lifecycleSnapshot().Queued)
	}
}

func TestSandboxWatchClearsStaleMarkOnRunningTask(t *testing.T) {
	s, m, _ := newSandboxWatchFixture(t)
	task, err := m.CreateTask("watch stale mark", "mark cleanup", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	// Mark present on a task that already runs (resumed by hand): the tick
	// must clear the mark without side effects.
	s.engine.Run(s.ctx, task)
	s.engine.markSandboxAutoPaused(task.ID)
	s.sandboxWatchTick(context.Background())
	if _, ok := s.engine.sandboxAutoPausedTasks()[task.ID]; ok {
		t.Fatalf("stale auto-pause mark kept on task %s", task.ID)
	}
	if !s.engine.Started(task.ID) || s.engine.IsPaused(task.ID) {
		t.Fatal("tick disturbed a running task")
	}
}

// An admission during the outage (operator resume, queue promotion) runs Run,
// which fails and marks the task, then lifts the pause: the task is unpaused
// with no loops. Once the runner is back the watch must start them instead of
// dropping the mark as stale.
func TestSandboxWatchStartsTaskAdmittedDuringOutage(t *testing.T) {
	s, m, stub := newSandboxWatchFixture(t)
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("watch outage admission", "start the loops on recovery", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	stub.mu.Lock()
	stub.healthEr = sandbox.ErrRunnerUnavailable
	stub.mu.Unlock()
	if _, err := s.admitTask(task, "resume"); err != nil {
		t.Fatal(err)
	}
	if s.engine.Started(task.ID) {
		t.Fatal("loops started during the outage")
	}
	stub.mu.Lock()
	stub.healthEr = nil
	stub.mu.Unlock()
	s.sandboxWatchTick(context.Background())
	if !s.engine.Started(task.ID) {
		t.Fatalf("task admitted during the outage never started its loops (paused=%v)", s.engine.IsPaused(task.ID))
	}
}

// Engine.Run on a task whose loops already run (opening it in the UI, a
// follow-up admission) only nudges a planning round: a failed runner probe
// must not pause the task or kill its sandbox.
func TestRunOnStartedTaskIgnoresFailedHealthProbe(t *testing.T) {
	s, m, stub := newSandboxWatchFixture(t)
	task, err := m.CreateTask("run started task", "no kill on re-entry", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s.engine.Run(s.ctx, task)
	if !s.engine.Started(task.ID) {
		t.Fatal("loops not started with a healthy runner")
	}
	stub.mu.Lock()
	stub.healthEr = sandbox.ErrRunnerUnavailable
	stub.mu.Unlock()
	s.engine.Run(s.ctx, task)
	stub.mu.Lock()
	kills := len(stub.kills)
	stub.mu.Unlock()
	if s.engine.IsPaused(task.ID) || kills != 0 {
		t.Fatalf("re-entering Run paused=%v kills=%d, want an untouched running task", s.engine.IsPaused(task.ID), kills)
	}
}

// A start refused for a down runner cancels the task's runs with the sandbox
// cause, not the orchestrating agent's.
func TestRunRunnerDownUsesSandboxCause(t *testing.T) {
	s, m, _ := newSandboxWatchFixture(t)
	task, err := m.CreateTask("run runner down cause", "sandbox cause", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	run := s.engine.execContextFor(context.Background(), task.ID)
	startTaskRunnerDown(t, s, m, task)
	if !errors.Is(context.Cause(run), agent.AbortSandboxUnavailable) {
		t.Fatalf("cause = %v, want %v", context.Cause(run), agent.AbortSandboxUnavailable)
	}
}

func TestPauseSandboxUnavailableMarksAndKills(t *testing.T) {
	stub := &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}
	e := NewEngine(nil)
	e.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())

	e.PauseSandboxUnavailable("88", agent.AbortPausedByOrchestrator)
	if len(stub.kills) != 1 || stub.kills[0] != "88" {
		t.Fatalf("PauseSandboxUnavailable did not kill the sandbox task: %+v", stub.kills)
	}
	if !e.IsPaused("88") {
		t.Fatal("task not paused")
	}
	if _, ok := e.sandboxAutoPausedTasks()["88"]; !ok {
		t.Fatal("auto-pause mark missing")
	}
	// Second pause of the same task keeps a single fresh mark.
	e.PauseSandboxUnavailable("88", agent.AbortPausedByOrchestrator)
	if got := len(e.sandboxAutoPausedTasks()); got != 1 {
		t.Fatalf("marks after re-pause = %d, want 1", got)
	}
	e.clearSandboxAutoPaused("88")
	if got := len(e.sandboxAutoPausedTasks()); got != 0 {
		t.Fatalf("marks after clear = %d, want 0", got)
	}
}
