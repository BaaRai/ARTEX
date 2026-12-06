package server

import (
	"testing"
	"time"
)

// Onda 3.1 bootstrap: the seed direct-solve intent ("try it yourself before
// the search machinery starts", CAIRN-style Bootstrap) flips to DEFAULT ON.
// Omitted/null ⇒ true; explicit false keeps the classic plan-then-execute
// flow. Name-collision note pinned here for readers: tasks.queue_mode
// 'bootstrap' means first-launch vs resume and has nothing to do with this
// flag (db/schema.sql:538).

func TestResolveSeedFirstFlagDefault(t *testing.T) {
	if !resolveSeedFirstFlag(nil) {
		t.Fatal("omitted must default ON (bootstrap direct-solve)")
	}
	tr := true
	fa := false
	if !resolveSeedFirstFlag(&tr) || resolveSeedFirstFlag(&fa) {
		t.Fatal("explicit values must be honored")
	}
}

func hasSeedIntent(t *testing.T, task *Task) bool {
	t.Helper()
	nodes, err := task.Store.ReadyFrontier(50)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.Kind == "intent" && n.Origin == "seed" {
			return true
		}
	}
	return false
}

func TestLaunchTaskSeedsByDefault(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t) // open goal present ⇒ the planner loop would otherwise need a round first
	f.s.launchTask(task, "seed text "+task.Goal, resolveSeedFirstFlag(nil))
	waitUntil(t, "seed intent on default launch", func() bool { return hasSeedIntent(t, task) })
}

func TestLaunchTaskHonorsExplicitFalse(t *testing.T) {
	f := newTargetScopeFixture(t)
	task := f.newTask(t)
	fa := false
	f.s.launchTask(task, "seed text "+task.Goal, resolveSeedFirstFlag(&fa))
	// Grace period: launchTask is async internally; without a resolver the
	// engine loops no-op, so anything that shows up late would be noise.
	time.Sleep(800 * time.Millisecond)
	if hasSeedIntent(t, task) {
		t.Fatal("explicit false must not seed a first intent")
	}
}
