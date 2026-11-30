package server

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// scnFlagNames are the switches that change what an agent puts on the wire.
var scnFlagNames = []string{
	"ARTEX_WORKER_CONTEXT", "ARTEX_BOUNDED_CONTEXT", "ARTEX_CACHE_PREFIX", "ARTEX_COMPACTION_MEMO",
	"ARTEX_DATA_ENVELOPE", "ARTEX_TOOL_RAG", "ARTEX_BUDGET",
}

// scnSetFlags makes the switches exactly what set says: a switch that is not in set is unset,
// never inherited from the environment of whoever runs the tests. The original state is
// restored when the test ends.
func scnSetFlags(t *testing.T, set map[string]string) {
	t.Helper()
	for _, name := range scnFlagNames {
		t.Setenv(name, "") // registers the restore of the original state
		if v, ok := set[name]; ok {
			if err := os.Setenv(name, v); err != nil {
				t.Fatalf("set %s: %v", name, err)
			}
		} else if err := os.Unsetenv(name); err != nil {
			t.Fatalf("unset %s: %v", name, err)
		}
	}
}

// scnSetting sets a row of the settings table for the length of the test and puts back what
// was there, or removes the row when there was none.
func scnSetting(t *testing.T, m *Manager, key, value string) {
	t.Helper()
	old, had, err := m.pg.GetSetting(key)
	if err != nil {
		t.Fatalf("read setting %s: %v", key, err)
	}
	if err := m.pg.SetSetting(key, value); err != nil {
		t.Fatalf("write setting %s: %v", key, err)
	}
	t.Cleanup(func() {
		var err error
		if had {
			err = m.pg.SetSetting(key, old)
		} else {
			_, err = m.pg.Exec(`DELETE FROM settings WHERE key = $1`, key)
		}
		if err != nil {
			t.Errorf("restore setting %s: %v", key, err)
		}
	})
}

// ---- scenario: parallel workers

// Four workers take eight intents. Each intent carries a marker, and the replay server picks the
// script of a worker by the marker in its own request, so a worker that is handed another
// worker's answer shows at once: seven distinct markers, and two intents that share the seventh.
// The two on the shared lane run in separate sessions and must each get the whole script from its
// first step, which only holds when every session keeps its own step counter. Every usage row
// must carry the id of the intent that made the call.
//
// The run uses the compact worker launch (ARTEX_WORKER_CONTEXT=1). The launch message of the
// default configuration lists every open and running intent of the task with its summary, so
// each worker's request would carry every marker, and a marker could not tell the lanes apart.
// The compact launch carries the assigned intent only (agent/context_projection.go,
// scopedWorkerContext).
func TestScnParallelWorkers(t *testing.T) {
	scnLeakCheck(t)
	scnSetFlags(t, map[string]string{"ARTEX_WORKER_CONTEXT": "1"})
	w := scnStartWire(t, "parallel-workers")
	m := scnNewManager(t)
	scnSetting(t, m, settingWorkers, "4")
	s := scnNewServer(t, m)
	profile := scnProfile(t, m, "workers", w.url(), nil)
	// No goal: the engine settles the task as done when the last intent is finished, without a
	// planner round, so the only requests on the wire are the workers'.
	task := scnTask(t, m, s, "parallel workers", "", profile)

	// laneBase is the input-token count of a lane's first step in the fixture; step n adds n.
	laneBase := map[string]int{"alpha": 1000, "bravo": 2000, "charlie": 3000, "delta": 4000, "echo": 5000, "foxtrot": 6000, "golf": 7000}
	seed := []string{"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "golf"}
	lane := map[int64]string{} // intent id -> lane
	var ids []int64
	for i, name := range seed {
		text := fmt.Sprintf("SCN-INTENT-%s look at branch %d of the scenario", strings.ToUpper(name), i)
		id, err := task.Store.AddIntent(map[string]any{"summary": text}, 1, nil, "scenario")
		if err != nil {
			t.Fatal(err)
		}
		lane[id] = name
		ids = append(ids, id)
	}

	// sample the number of runs the engine holds at once.
	var peak atomic.Int64
	stop := make(chan struct{})
	var sampler sync.WaitGroup
	sampler.Add(1)
	go func() {
		defer sampler.Done()
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				s.engine.workMu.Lock()
				n := int64(len(s.engine.work))
				s.engine.workMu.Unlock()
				if n > peak.Load() {
					peak.Store(n)
				}
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		sampler.Wait()
	})

	s.engine.Run(t.Context(), task)
	scnWait(t, "the task to settle as done", func() bool { return m.TaskStatus(task.ID) == "done" })

	if got := peak.Load(); got != 4 {
		t.Errorf("the engine held at most %d runs at once, want 4 (one per worker)", got)
	}

	// Lanes: a lane that serves one intent saw steps 0, 1, 2 once each; the shared lane saw
	// every step twice, once per session. Nothing reached a lane it did not belong to.
	steps := map[string][]int{}
	for _, ex := range w.srv.Exchanges() {
		steps[ex.Lane] = append(steps[ex.Lane], ex.Step)
	}
	for name := range laneBase {
		got := steps[name]
		slices.Sort(got)
		want := []int{0, 1, 2}
		if name == "golf" {
			want = []int{0, 0, 1, 1, 2, 2}
		}
		if !slices.Equal(got, want) {
			t.Errorf("lane %s served steps %v, want %v", name, got, want)
		}
	}
	if len(steps) != len(laneBase) {
		t.Errorf("requests reached lanes %v, want only the %d lanes of the fixture", steps, len(laneBase))
	}
	if c := w.srv.Counts(); c.Matched != 24 {
		t.Errorf("the replay server answered %d requests, want 24 (three per intent)", c.Matched)
	}

	// Usage rows: three per intent, with the tokens of that intent's own lane and its own id.
	rows := scnUsage(t, m, task.ID)
	byIntent := map[int64][]scnUsageRow{}
	for _, r := range rows {
		byIntent[r.IntentID] = append(byIntent[r.IntentID], r)
	}
	if len(rows) != 24 || len(byIntent) != len(ids) {
		t.Fatalf("usage rows = %d for %d intent ids, want 24 rows for %d intents: %+v", len(rows), len(byIntent), len(ids), rows)
	}
	for _, id := range ids {
		var got []int
		for _, r := range byIntent[id] {
			if r.Worker != "worker" {
				t.Errorf("intent %d: a row of %q, want worker rows only", id, r.Worker)
			}
			got = append(got, r.Input)
		}
		b := laneBase[lane[id]]
		if want := []int{b, b + 1, b + 2}; !slices.Equal(got, want) {
			t.Errorf("intent %d (lane %s): usage rows carry input tokens %v, want %v", id, lane[id], got, want)
		}
	}

	// Every intent finished, and the text it ended with is its own lane's.
	for _, id := range ids {
		node, err := task.Store.GetNode(id)
		if err != nil || node == nil {
			t.Fatalf("read intent %d: %v", id, err)
		}
		if node.State != "done" {
			t.Errorf("intent %d (lane %s) ended %q, want done", id, lane[id], node.State)
		}
		acts, _, err := task.Store.ActivityList(&id, 0, 1000)
		if err != nil {
			t.Fatal(err)
		}
		own, foreign := 0, 0
		for _, a := range acts {
			for other := range laneBase {
				if strings.Contains(a.Summary, "finished on lane "+other) {
					if other == lane[id] {
						own++
					} else {
						foreign++
					}
				}
			}
		}
		if own != 1 || foreign != 0 {
			t.Errorf("intent %d (lane %s): %d own and %d foreign final answers among its activity, want 1 and 0", id, lane[id], own, foreign)
		}
	}
}
