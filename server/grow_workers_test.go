package server

import (
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/norma/llm"
)

// blockingWorkerProvider is the recording stub behind every work#N loop: each
// Complete call blocks until release closes or its run is cancelled, and it
// counts how many calls are in flight and how many saw a cancellation.
type blockingWorkerProvider struct {
	release   chan struct{}
	active    atomic.Int32
	cancelled atomic.Int32
}

func (p *blockingWorkerProvider) Complete(ctx context.Context, _ llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.active.Add(1)
	defer p.active.Add(-1)
	select {
	case <-p.release:
		return planningText("released"), "end_turn", llm.Usage{}, nil
	case <-ctx.Done():
		p.cancelled.Add(1)
		return llm.Message{}, "", llm.Usage{}, context.Cause(ctx)
	}
}

func (p *blockingWorkerProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(y func(llm.StreamEvent, error) bool) { y(llm.StreamEvent{}, context.Canceled) }
}

// growWorkersFixture is planningLoopFixture (workers=1, running task) with
// three open intents, an idle planner and the blocking worker stub. Cleanup
// stops the task first, so the blocked stubs end by cancellation.
func growWorkersFixture(t *testing.T) (*Manager, *Task, *Engine, *blockingWorkerProvider) {
	t.Helper()
	m, task, e := planningLoopFixture(t)
	for _, summary := range []string{"Compare fixture pair one", "Compare fixture pair two", "Compare fixture pair three"} {
		if _, err := task.Store.AddIntent(map[string]any{"summary": summary}, 1, nil, "planner"); err != nil {
			t.Fatal(err)
		}
	}
	planner := &planningLoopProvider{response: func(int, llm.CompletionRequest) (llm.Message, string, error) {
		return planningText("Intents are queued."), "end_turn", nil
	}}
	p := agent.NewPlanner(planner, "fixture", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	stub := &blockingWorkerProvider{release: make(chan struct{})}
	w := agent.NewWorker(stub, "fixture-worker", t.TempDir(), nil, 100000, 4)
	w.SetNonStreaming(func() bool { return true })
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return p, w })
	return m, task, e, stub
}

// intentClaimers returns the sorted distinct claimed_by (owner) names over the
// task's intents and how many intents are running now.
func intentClaimers(t *testing.T, m *Manager, task *Task) ([]string, int) {
	t.Helper()
	rows, err := m.pg.Query(`SELECT DISTINCT owner FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND COALESCE(owner,'')<>'' ORDER BY owner`, task.Store.ID())
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	names := []string{}
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	var running int
	if err := m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='running'`, task.Store.ID()).Scan(&running); err != nil {
		t.Fatal(err)
	}
	return names, running
}

// waitClaimers waits until the claimer set equals want with len(want) intents
// running and len(want) stubs blocked, and fails with the last observed state.
func waitClaimers(t *testing.T, m *Manager, task *Task, stub *blockingWorkerProvider, want []string) {
	t.Helper()
	var names []string
	var running int
	until := time.Now().Add(10 * time.Second)
	for time.Now().Before(until) {
		names, running = intentClaimers(t, m, task)
		if reflect.DeepEqual(names, want) && running == len(want) && int(stub.active.Load()) == len(want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("claimed_by=%v running=%d blocked=%d, want claimed_by=%v running=%d blocked=%d", names, running, stub.active.Load(), want, len(want), len(want))
}

// holdClaimers asserts the claimer set stays exactly want for d: no further
// loop claims while the running stubs stay blocked.
func holdClaimers(t *testing.T, m *Manager, task *Task, stub *blockingWorkerProvider, want []string, d time.Duration) {
	t.Helper()
	until := time.Now().Add(d)
	for time.Now().Before(until) {
		names, running := intentClaimers(t, m, task)
		if !reflect.DeepEqual(names, want) || running != len(want) || int(stub.active.Load()) != len(want) {
			t.Fatalf("claimed_by=%v running=%d blocked=%d, want claimed_by=%v running=%d blocked=%d", names, running, stub.active.Load(), want, len(want), len(want))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// startOneWorker runs the task with workers=1, then runs it again with the
// setting unchanged; only work#1 may claim.
func startOneWorker(t *testing.T, m *Manager, task *Task, e *Engine, stub *blockingWorkerProvider) {
	t.Helper()
	e.Run(t.Context(), task)
	waitClaimers(t, m, task, stub, []string{"work#1"})
	e.Run(t.Context(), task)
	if got := e.startedWorkers(task.ID); got != 1 {
		t.Fatalf("startedWorkers=%d after a repeat Run with workers=1, want 1", got)
	}
	holdClaimers(t, m, task, stub, []string{"work#1"}, 2*time.Second)
}

func TestGrowWorkersRepeatRunUnchangedSettingKeepsOneWorker(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	if got := e.startedWorkers(task.ID); got != 1 {
		t.Fatalf("startedWorkers=%d, want 1", got)
	}
	if got := stub.cancelled.Load(); got != 0 {
		t.Fatalf("stub cancellations=%d, want 0", got)
	}
}

func TestGrowWorkersRepeatRunRaisedSettingStartsNewLoops(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	e.Run(t.Context(), task)
	if got := e.startedWorkers(task.ID); got != 3 {
		t.Errorf("startedWorkers=%d after raising workers to 3, want 3", got) // keep going: the claimer set is reported too
	}
	waitClaimers(t, m, task, stub, []string{"work#1", "work#2", "work#3"})
	if got := stub.cancelled.Load(); got != 0 {
		t.Fatalf("stub cancellations=%d, want 0", got)
	}
}

func TestGrowWorkersLoweredSettingNeverShrinks(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	e.Run(t.Context(), task)
	waitClaimers(t, m, task, stub, []string{"work#1", "work#2", "work#3"})
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	e.Run(t.Context(), task)
	if got := e.startedWorkers(task.ID); got != 3 {
		t.Fatalf("startedWorkers=%d after lowering workers to 1, want 3", got)
	}
	holdClaimers(t, m, task, stub, []string{"work#1", "work#2", "work#3"}, time.Second)
	if got := stub.cancelled.Load(); got != 0 {
		t.Fatalf("stub cancellations=%d after lowering workers, want 0", got)
	}
}

func TestGrowWorkersSettingsPutGrowsStartedTask(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	s := &Server{m: m, engine: e}
	rec := httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"workers":2}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings {workers:2} = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := m.Workers(); got != 2 {
		t.Fatalf("workers setting=%d, want 2", got)
	}
	if got := e.startedWorkers(task.ID); got != 2 {
		t.Fatalf("startedWorkers=%d after PUT workers=2, want 2", got)
	}
	waitClaimers(t, m, task, stub, []string{"work#1", "work#2"})
}

func TestGrowWorkersWhilePausedClaimsNothingUntilResume(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	e.Pause(task.ID, agent.AbortPausedByUser)
	e.Run(t.Context(), task)
	if err := m.SetWorkers(2); err != nil {
		t.Fatal(err)
	}
	e.Run(t.Context(), task)
	if got := e.startedWorkers(task.ID); got != 2 {
		t.Fatalf("startedWorkers=%d after raising workers to 2 while paused, want 2", got)
	}
	holdClaimers(t, m, task, stub, []string{}, 2*time.Second)
	e.Resume(task)
	waitClaimers(t, m, task, stub, []string{"work#1", "work#2"})
	if got := stub.cancelled.Load(); got != 0 {
		t.Fatalf("stub cancellations=%d, want 0", got)
	}
}

// taskRuntimeOf returns the task's runtime, or nil when it has none.
func taskRuntimeOf(e *Engine, taskID string) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	return e.runtimes[taskID]
}

// recordLocalCleanup replaces the local process cleanup BeginDelete runs with
// one that records the task dir it was given.
func recordLocalCleanup(e *Engine) *[]string {
	dirs := &[]string{}
	e.localCleanup = func(dir string, _ ExecPrivilege) error {
		*dirs = append(*dirs, dir)
		return nil
	}
	return dirs
}

func TestGrowWorkersSkipsTaskBeingDeleted(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	dirs := recordLocalCleanup(e)
	if !e.BeginDelete(task.ID) {
		t.Fatal("BeginDelete=false, want true")
	}
	if !reflect.DeepEqual(*dirs, []string{""}) {
		t.Fatalf("local cleanup dirs=%q, want [\"\"]", *dirs)
	}
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	if got := e.growWorkers(task); got != 0 {
		t.Fatalf("growWorkers=%d while the task is being deleted, want 0", got)
	}
	if got := e.startedWorkers(task.ID); got != 1 {
		t.Fatalf("startedWorkers=%d while the task is being deleted, want 1", got)
	}
}

func TestGrowWorkersGrowsAfterDeleteIsAborted(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	recordLocalCleanup(e)
	if !e.BeginDelete(task.ID) {
		t.Fatal("BeginDelete=false, want true")
	}
	e.AbortDelete(task.ID, false)
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	if got := e.growWorkers(task); got != 3 {
		t.Fatalf("growWorkers=%d after the delete was aborted, want 3", got)
	}
	if got := e.startedWorkers(task.ID); got != 3 {
		t.Fatalf("startedWorkers=%d after the delete was aborted, want 3", got)
	}
}

// A task marked started with a recorded loop count but no runtime must not get
// a new, parentless runtime from growWorkers.
func TestGrowWorkersNeverCreatesARuntime(t *testing.T) {
	m, task, e, _ := growWorkersFixture(t)
	e.started.Store(task.ID, true)
	e.workerCount.Store(task.ID, 1)
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	if got := e.growWorkers(task); got != 1 {
		t.Fatalf("growWorkers=%d for a task with no runtime, want 1", got)
	}
	if rt := taskRuntimeOf(e, task.ID); rt != nil {
		t.Fatalf("runtime=%p after growWorkers on a task with no runtime, want nil", rt)
	}
	if got := e.startedWorkers(task.ID); got != 1 {
		t.Fatalf("startedWorkers=%d for a task with no runtime, want 1", got)
	}
}

// Positive twin: with a runtime in place, growWorkers adds to that runtime and
// the new loops run under its context.
func TestGrowWorkersAddsToTheExistingRuntime(t *testing.T) {
	m, task, e, _ := growWorkersFixture(t)
	e.started.Store(task.ID, true)
	e.workerCount.Store(task.ID, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	want := e.registerTaskRoutines(ctx, task.ID, 0)
	if want == nil {
		t.Fatal("registerTaskRoutines returned nil")
	}
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	if got := e.growWorkers(task); got != 3 {
		t.Fatalf("growWorkers=%d for a task with a runtime, want 3", got)
	}
	if got := taskRuntimeOf(e, task.ID); got != want {
		t.Fatalf("runtime=%p after growWorkers, want the existing %p", got, want)
	}
	if got := e.startedWorkers(task.ID); got != 3 {
		t.Fatalf("startedWorkers=%d for a task with a runtime, want 3", got)
	}
}

func TestGrowWorkersSkipsTerminalTask(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetWorkers(3); err != nil {
		t.Fatal(err)
	}
	if got := e.growWorkers(task); got != 1 {
		t.Fatalf("growWorkers=%d for a done task, want 1", got)
	}
	if got := e.startedWorkers(task.ID); got != 1 {
		t.Fatalf("startedWorkers=%d for a done task, want 1", got)
	}
	// Positive twin on the same task: back to running, the raise applies.
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if got := e.growWorkers(task); got != 3 {
		t.Fatalf("growWorkers=%d after the task returned to running, want 3", got)
	}
	if got := e.startedWorkers(task.ID); got != 3 {
		t.Fatalf("startedWorkers=%d after the task returned to running, want 3", got)
	}
}

func TestSetWorkersAcceptsTheUpperBound(t *testing.T) {
	m, _, _ := planningLoopFixture(t)
	if err := m.SetWorkers(64); err != nil {
		t.Fatalf("SetWorkers(64) = %v, want nil", err)
	}
	if got := m.Workers(); got != 64 {
		t.Fatalf("workers setting=%d, want 64", got)
	}
}

func TestSetWorkersRejectsAboveTheUpperBound(t *testing.T) {
	m, _, _ := planningLoopFixture(t)
	err := m.SetWorkers(65)
	if err == nil || err.Error() != "workers must be <=64" {
		t.Fatalf("SetWorkers(65) = %v, want \"workers must be <=64\"", err)
	}
	if got := m.Workers(); got != 1 {
		t.Fatalf("workers setting=%d after a rejected SetWorkers(65), want 1", got)
	}
}

func TestPutSettingsWorkersUpperBound(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	s := &Server{m: m, engine: e}
	rec := httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"workers":2000}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT /api/settings {workers:2000} = %d, want 400: %s", rec.Code, rec.Body)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("PUT /api/settings {workers:2000} body=%q: %v", rec.Body, err)
	}
	if want := map[string]string{"error": "workers must be <=64"}; !reflect.DeepEqual(body, want) {
		t.Fatalf("PUT /api/settings {workers:2000} body=%v, want %v", body, want)
	}
	if got := m.Workers(); got != 1 {
		t.Fatalf("workers setting=%d after a rejected PUT, want 1", got)
	}
	if got := e.startedWorkers(task.ID); got != 1 {
		t.Fatalf("startedWorkers=%d after a rejected PUT, want 1", got)
	}
	// Positive twin: the bound itself is accepted and grows the started task.
	rec = httptest.NewRecorder()
	s.putSettings(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"workers":64}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings {workers:64} = %d, want 200: %s", rec.Code, rec.Body)
	}
	if got := m.Workers(); got != 64 {
		t.Fatalf("workers setting=%d after PUT workers=64, want 64", got)
	}
	if got := e.startedWorkers(task.ID); got != 64 {
		t.Fatalf("startedWorkers=%d after PUT workers=64, want 64", got)
	}
}

func TestWorkersClampsALegacyValueAboveTheUpperBound(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	// SetWorkers rejects 2000, so write the legacy row the way an older build did.
	if err := m.pg.SetSetting(settingWorkers, "2000"); err != nil {
		t.Fatal(err)
	}
	if got := m.Workers(); got != 64 {
		t.Fatalf("Workers()=%d for a stored workers=2000, want 64", got)
	}
	if got := e.growWorkers(task); got != 64 {
		t.Fatalf("growWorkers=%d for a stored workers=2000, want 64", got)
	}
	if got := e.startedWorkers(task.ID); got != 64 {
		t.Fatalf("startedWorkers=%d for a stored workers=2000, want 64", got)
	}
}

func TestWorkersKeepsAStoredValueAtOrBelowTheUpperBound(t *testing.T) {
	// Positive twin: values inside 1..64 read back unchanged, the bound included.
	m, _, _ := planningLoopFixture(t)
	for _, tc := range []struct {
		stored string
		want   int
	}{{"64", 64}, {"63", 63}, {"5", 5}} {
		if err := m.pg.SetSetting(settingWorkers, tc.stored); err != nil {
			t.Fatal(err)
		}
		if got := m.Workers(); got != tc.want {
			t.Fatalf("Workers()=%d for a stored workers=%s, want %d", got, tc.stored, tc.want)
		}
	}
}
