package intercept

import (
	"fmt"
	"testing"
)

// baselineBound is the most baselines the guard may keep (maxBaselines),
// written as a literal so this test compiles against the code it holds to a
// bound and states that bound itself.
const baselineBound = 1 << 16

func baselineCount(g *StatefulTargetGuard) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.baselines)
}

// TestGuardDoesNotKeepEveryBaselineItRecorded is the bound: one guard serves
// every task of the process, and a task never removes the baselines it
// recorded, so the map must not grow with every host every task ever read.
func TestGuardDoesNotKeepEveryBaselineItRecorded(t *testing.T) {
	g := NewStatefulTargetGuard()
	tasks := 8
	perTask := baselineBound/tasks + 500
	for task := 0; task < tasks; task++ {
		for n := 0; n < perTask; n++ {
			g.RecordBaseline(fmt.Sprintf("task-%d", task), fmt.Sprintf("h%d.example", n))
		}
	}
	if got := baselineCount(g); got > baselineBound {
		t.Fatalf("the guard kept %d baselines, more than the %d it may keep", got, baselineBound)
	}
}

// TestGuardKeepsEveryBaselineUnderTheBound: the bound only starts to drop
// baselines once it is reached.
func TestGuardKeepsEveryBaselineUnderTheBound(t *testing.T) {
	g := NewStatefulTargetGuard()
	for n := 0; n < 1000; n++ {
		g.RecordBaseline("task-1", fmt.Sprintf("h%d.example", n))
	}
	for n := 0; n < 1000; n++ {
		if host := fmt.Sprintf("h%d.example", n); !g.HasBaseline("task-1", host) {
			t.Fatalf("the guard dropped the baseline of %s below its bound", host)
		}
	}
}

// TestGuardNeverInventsABaseline: making room must only ever drop a baseline,
// never record one. A host nothing recorded stays unapproved, so a mutation
// there is still refused.
func TestGuardNeverInventsABaseline(t *testing.T) {
	g := NewStatefulTargetGuard()
	for n := 0; n < baselineBound+1000; n++ {
		g.RecordBaseline("task-1", fmt.Sprintf("h%d.example", n))
	}
	if g.HasBaseline("task-1", "never-recorded.example") {
		t.Fatal("the guard reported a baseline for a host nothing recorded")
	}
}

// TestForgetTaskDropsOnlyThatTasksBaselines: a finished task's baselines go, and
// the tasks still running keep theirs.
func TestForgetTaskDropsOnlyThatTasksBaselines(t *testing.T) {
	g := NewStatefulTargetGuard()
	for n := 0; n < 100; n++ {
		g.RecordBaseline("running", fmt.Sprintf("h%d.example", n))
		g.RecordBaseline("finished", fmt.Sprintf("h%d.example", n))
	}
	g.ForgetTask("finished")
	if got := baselineCount(g); got != 100 {
		t.Fatalf("after forgetting one task the guard kept %d baselines, want the 100 of the running task", got)
	}
	for n := 0; n < 100; n++ {
		host := fmt.Sprintf("h%d.example", n)
		if !g.HasBaseline("running", host) {
			t.Fatalf("the running task lost its baseline for %s", host)
		}
		if g.HasBaseline("finished", host) {
			t.Fatalf("the finished task kept its baseline for %s", host)
		}
	}
}

// TestActiveTaskKeepsEveryBaselineAtTheCap is the case BaaRai raised: a task that
// has ended used to leave its baselines in the shared map, so the cap was spent
// on finished tasks and eviction dropped a running task's baselines by chance,
// after which requireStatefulBaselines refused a mutation that should pass. With
// the finished task's baselines dropped when it ends, a running task's own
// baselines are never what eviction reaches for.
func TestActiveTaskKeepsEveryBaselineAtTheCap(t *testing.T) {
	g := NewStatefulTargetGuard()
	// A long run filled the map with hosts a task that has since ended read.
	for n := 0; n < baselineBound-1000; n++ {
		g.RecordBaseline("finished", fmt.Sprintf("done%d.example", n))
	}
	g.ForgetTask("finished")
	if got := baselineCount(g); got != 0 {
		t.Fatalf("the finished task left %d baselines behind", got)
	}
	// The task still running records its own, and more, without the cap being
	// spent on the one that ended.
	const active = 20000
	for n := 0; n < active; n++ {
		g.RecordBaseline("running", fmt.Sprintf("active%d.example", n))
	}
	for n := 0; n < 1000; n++ {
		g.RecordBaseline("running", fmt.Sprintf("more%d.example", n))
	}
	if got := baselineCount(g); got != active+1000 {
		t.Fatalf("the guard kept %d baselines, want the %d of the running task", got, active+1000)
	}
	for n := 0; n < active; n++ {
		if host := fmt.Sprintf("active%d.example", n); !g.HasBaseline("running", host) {
			t.Fatalf("the running task lost its baseline for %s at the cap", host)
		}
	}
	if g.HasBaseline("finished", "done0.example") {
		t.Fatal("the finished task kept a baseline after it ended")
	}
}
