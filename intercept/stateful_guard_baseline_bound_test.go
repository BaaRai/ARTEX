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
