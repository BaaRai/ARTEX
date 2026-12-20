package server

import (
	"context"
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
	if got := e.taskWorkers(task.ID); got != 1 {
		t.Fatalf("taskWorkers=%d after a repeat Run with workers=1, want 1", got)
	}
	holdClaimers(t, m, task, stub, []string{"work#1"}, 2*time.Second)
}

func TestGrowWorkersRepeatRunUnchangedSettingKeepsOneWorker(t *testing.T) {
	m, task, e, stub := growWorkersFixture(t)
	startOneWorker(t, m, task, e, stub)
	if got := e.taskWorkers(task.ID); got != 1 {
		t.Fatalf("taskWorkers=%d, want 1", got)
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
	if got := e.taskWorkers(task.ID); got != 3 {
		t.Errorf("taskWorkers=%d after raising workers to 3, want 3", got) // keep going: the claimer set is reported too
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
	if got := e.taskWorkers(task.ID); got != 3 {
		t.Fatalf("taskWorkers=%d after lowering workers to 1, want 3", got)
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
	if got := e.taskWorkers(task.ID); got != 2 {
		t.Fatalf("taskWorkers=%d after PUT workers=2, want 2", got)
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
	if got := e.taskWorkers(task.ID); got != 2 {
		t.Fatalf("taskWorkers=%d after raising workers to 2 while paused, want 2", got)
	}
	holdClaimers(t, m, task, stub, []string{}, 2*time.Second)
	e.Resume(task)
	waitClaimers(t, m, task, stub, []string{"work#1", "work#2"})
	if got := stub.cancelled.Load(); got != 0 {
		t.Fatalf("stub cancellations=%d, want 0", got)
	}
}
