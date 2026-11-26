package server

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
)

// ---- scenario: restart in the middle of a run

// The process dies while a worker is in the middle of an intent. A new server on the same database
// and the same data directory picks the task up: the intent that was left running goes back to
// the frontier (Server.restoreTaskRuntimes), the worker finishes it without repeating what it had
// already done, the planner then gets one round whose view of the graph is the one stored in the
// database, and the usage ledger holds one row for every call on both sides of the restart.
//
// The first server dies the way a process does: its database connection is closed first, so
// nothing it still tries to write reaches the database, and then its run context is cancelled with
// the shutdown cause. The intent therefore stays "running", as after a kill.
func TestScnRestartContinuesTheRun(t *testing.T) {
	scnLeakCheck(t)
	w := scnStartWire(t, "restart")
	// admin is a manager the scenario keeps open for its own reads and for the cleanup; neither
	// server's manager knows the task until its server starts.
	admin := scnNewManager(t)
	sAdmin := scnNewServer(t, admin)
	profile := scnProfile(t, admin, "restart", w.url(), nil)
	dir := t.TempDir()
	m1, closeFirst := scnOpenManager(t, dir)
	s1 := scnNewServer(t, m1)
	task := scnTask(t, admin, sAdmin, "restart", "scenario goal", profile)
	scnGoal(t, task, "scenario goal")
	intent, err := task.Store.AddIntent(map[string]any{"summary": "SCN-INTENT-RESTART explore the first branch"}, 1, nil, "scenario")
	if err != nil {
		t.Fatal(err)
	}
	state := func() string {
		n, err := task.Store.GetNode(intent)
		if err != nil || n == nil {
			t.Fatalf("read the intent: %v", err)
		}
		return n.State
	}
	factsBeforeRestart := func() int {
		facts, err := task.Store.ListByKind(db.KindFact, 100)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range facts {
			if strings.Contains(string(f.Payload), "SCN-FACT-BEFORE-RESTART") {
				n++
			}
		}
		return n
	}

	// First server: the worker takes the intent, records a fact and starts its sleep. The
	// task is loaded into this server after the server has started, so that its start did not
	// begin the task's loops.
	m1.LoadExisting()
	first, ok := m1.Task(task.ID)
	if !ok {
		t.Fatalf("the first server does not know task %s", task.ID)
	}
	run1, die := context.WithCancelCause(t.Context())
	s1.engine.Run(run1, first)
	// The sleep tool runs for a second; the dying process finds the worker inside it. Both
	// calls so far are in the ledger by then.
	scnWait(t, "the worker to be in its sleep", func() bool {
		return len(w.requests("worker-restart")) == 2 && state() == "running" && len(scnUsage(t, admin, task.ID)) == 2
	})
	if got := factsBeforeRestart(); got != 1 {
		t.Fatalf("%d fact(s) before the restart, want 1", got)
	}

	// The process dies. Known limit: the database is closed before the cancel, which emulates a
	// process death. A graceful cancel with the database still open leaves the intent blocked, and
	// that case is not covered here.
	closeFirst()
	die(agent.AbortShutdown)
	s1.engine.runtimeMu.Lock()
	rt := s1.engine.runtimes[task.ID]
	s1.engine.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("the first engine has no runtime for the task")
	}
	rt.wg.Wait()
	if got := state(); got != "running" {
		t.Fatalf("the intent is %q after the crash, want running (left behind, as after a kill)", got)
	}
	if got := len(w.requests("planner")); got != 0 {
		t.Fatalf("%d planner request(s) before the restart, want 0", got)
	}

	// Second server on the same database and data directory. Its start restores the task.
	m2, _ := scnOpenManager(t, dir)
	ctx2, stop2 := context.WithCancel(context.Background())
	d2 := t.TempDir()
	s2 := New(ctx2, m2, d2, d2, d2)
	t.Cleanup(func() {
		s2.engine.StopTask(task.ID)
		stop2()
		s2.archiveWG.Wait()
	})

	scnWait(t, "the planner round after the restart", func() bool {
		return len(w.requests("planner")) == 1 && s2.engine.ActiveLLMCalls(task.ID) == 0
	})
	scnStays(t, "planner requests after the restart", s2.engine.debounce+700*time.Millisecond, func() int { return len(w.requests("planner")) }, 1)

	// The run continued where it stopped: the second request after the fact was the sleep, the
	// third came after the restart, and the fact was written once.
	var steps []int
	for _, ex := range w.requests("worker-restart") {
		steps = append(steps, ex.Step)
	}
	if len(steps) != 3 || steps[0] != 0 || steps[1] != 1 || steps[2] != 2 {
		t.Errorf("worker steps on the wire = %v, want [0 1 2]", steps)
	}
	if got := state(); got != "done" {
		t.Errorf("the intent is %q after the restart, want done", got)
	}
	if got := factsBeforeRestart(); got != 1 {
		t.Errorf("%d copies of the fact after the restart, want 1 (the tool must not run again)", got)
	}
	if st := m2.TaskStatus(task.ID); isTerminalStatus(st) {
		t.Errorf("the task is %q after the restart, want it still running", st)
	}

	// The planner's one request carries one snapshot of the graph, and it is the stored one.
	planner := w.bodies(fmt.Sprintf("exp%d-planner", task.ExpID))
	if len(planner) != 1 {
		t.Fatalf("%d planner request bodies, want 1", len(planner))
	}
	if n := strings.Count(planner[0], "This round's situation"); n != 1 {
		t.Errorf("the planner request holds %d snapshots of the graph, want 1", n)
	}
	for _, want := range []string{"SCN-FACT-BEFORE-RESTART", "SCN-INTENT-RESTART"} {
		if !strings.Contains(planner[0], want) {
			t.Errorf("the planner's snapshot does not hold %q, which the database has", want)
		}
	}

	// One usage row per call on either side of the restart: three for the intent, one for the planner.
	var worker, plan []scnUsageRow
	for _, r := range scnUsage(t, admin, task.ID) {
		switch r.Worker {
		case "worker":
			worker = append(worker, r)
		case "planner":
			plan = append(plan, r)
		}
	}
	if len(worker) != 3 || len(plan) != 1 {
		t.Fatalf("usage rows: %d worker and %d planner, want 3 and 1: %+v", len(worker), len(plan), worker)
	}
	for i, r := range worker {
		if want := []int{1000, 1100, 1200}[i]; r.IntentID != intent || r.Input != want {
			t.Errorf("worker row %d = %+v, want intent %d with %d input tokens", i, r, intent, want)
		}
	}
}
