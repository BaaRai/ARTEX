package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newStateBackend(t *testing.T, dir string, mod func(*KubeConfig)) (*fakeKubeAPI, *KubernetesBackend, *fakeClock) {
	t.Helper()
	f, _, b, clk := newScaleBackend(t, func(c *KubeConfig) {
		c.StateDir = dir
		if mod != nil {
			mod(c)
		}
	})
	return f, b, clk
}

// TestKubeStateSurvivesRestart: history, totals and cold-start samples written
// by one backend are what a new backend (a restarted runner) reports.
func TestKubeStateSurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runner-state")
	f, b, clk := newStateBackend(t, dir, func(c *KubeConfig) { c.IdleTimeout = time.Minute })
	ctx := context.Background()
	mustExec(t, b, "a")
	mustExec(t, b, "b")
	clk.Advance(time.Minute)
	if n := b.reapIdle(ctx); n != 2 {
		t.Fatalf("reaped %d", n)
	}
	mustExec(t, b, "a")
	f.podMode["artex-w-"+kubeTaskHash("bad")] = "pull-error"
	if _, err := b.Exec(ctx, "bad", execReq("true")); err == nil {
		t.Fatal("exec succeeded with an unpullable image")
	}
	if err := b.FlushState(); err != nil {
		t.Fatal(err)
	}
	before, _ := b.Status(ctx)
	if !before.Scaling.Persisted || before.Scaling.Totals.ScaleUps != 3 || before.Scaling.Totals.ScaleDowns != 2 || before.Scaling.Totals.ScaleUpFailures != 1 {
		t.Fatalf("before restart: %+v", before.Scaling.Totals)
	}
	if fi, err := os.Stat(filepath.Join(dir, kubeStateFileName)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file: %v %v", fi, err)
	}
	// No temp files are left next to it.
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("state dir has %d entries", len(ents))
	}

	_, b2, _ := newStateBackend(t, dir, nil)
	after, _ := b2.Status(ctx)
	if !reflect.DeepEqual(after.Scaling.Events, before.Scaling.Events) {
		t.Fatalf("events after restart\n got %+v\nwant %+v", after.Scaling.Events, before.Scaling.Events)
	}
	if !reflect.DeepEqual(after.Scaling.ColdStart, before.Scaling.ColdStart) {
		t.Fatalf("cold start after restart %+v, want %+v", after.Scaling.ColdStart, before.Scaling.ColdStart)
	}
	if after.Scaling.Totals != before.Scaling.Totals {
		t.Fatalf("totals after restart %+v, want %+v", after.Scaling.Totals, before.Scaling.Totals)
	}
	// Live state is not persisted: it comes from the cluster through Recover.
	if after.Scaling.Active != 0 || len(after.Tasks) != 0 {
		t.Fatalf("restored live state: active=%d tasks=%d", after.Scaling.Active, len(after.Tasks))
	}
	// New events append to the restored history.
	mustExec(t, b2, "c")
	if got := scaleEvents(b2); got[len(got)-1] != "scale_up/first_exec/c" || len(got) != len(before.Scaling.Events)+1 {
		t.Fatalf("events = %v", got)
	}
}

func TestKubeStateDebouncedSave(t *testing.T) {
	old := kubeStateDebounce
	kubeStateDebounce = 50 * time.Millisecond
	t.Cleanup(func() { kubeStateDebounce = old })
	dir := t.TempDir()
	_, b, _ := newStateBackend(t, dir, nil)
	path := filepath.Join(dir, kubeStateFileName)
	for _, id := range []string{"a", "b", "c"} {
		mustExec(t, b, id)
	}
	waitFor(t, "debounced save", func() bool {
		st, err := readKubeState(path)
		return err == nil && len(st.Events) == 3
	})
	b.mu.Lock()
	pending := b.saveTimer != nil
	b.mu.Unlock()
	if pending {
		t.Fatal("a save is still pending after the burst was written")
	}
}

func TestKubeStateWithoutDirWritesNothing(t *testing.T) {
	_, _, b, _ := newScaleBackend(t, nil)
	mustExec(t, b, "a")
	if err := b.FlushState(); err != nil {
		t.Fatal(err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.saveTimer != nil {
		t.Fatal("save scheduled without a state directory")
	}
	if res := b.scalingStatusLocked(); res.Persisted || res.Totals.Since == "" {
		t.Fatalf("persisted=%v since=%q", res.Persisted, res.Totals.Since)
	}
}

func TestKubeStateCorruptOrMissingStartsEmpty(t *testing.T) {
	cases := map[string]string{
		"garbage":       "{not json",
		"wrong version": `{"version":99,"events":[{"time":"2026-12-01T10:00:00Z","task_id":"a","kind":"scale_up","reason":"first_exec"}]}`,
		"empty":         "",
		"oversized":     `{"version":1,"x":"` + strings.Repeat("a", kubeStateMaxBytes) + `"}`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, kubeStateFileName), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, b, _ := newStateBackend(t, dir, nil)
			res, _ := b.Status(context.Background())
			if len(res.Scaling.Events) != 0 || res.Scaling.ColdStart.Count != 0 || res.Scaling.Totals.ScaleUps != 0 {
				t.Fatalf("state from a bad file: %+v", res.Scaling)
			}
			// The next save replaces the bad file.
			mustExec(t, b, "a")
			if err := b.FlushState(); err != nil {
				t.Fatal(err)
			}
			if st, err := readKubeState(filepath.Join(dir, kubeStateFileName)); err != nil || len(st.Events) != 1 {
				t.Fatalf("after save: %+v %v", st, err)
			}
		})
	}
	t.Run("missing dir", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "not", "yet")
		_, b, _ := newStateBackend(t, dir, nil)
		mustExec(t, b, "a")
		if err := b.FlushState(); err != nil {
			t.Fatalf("save into a missing dir: %v", err)
		}
	})
}

// TestKubeStateLoadIsBoundedAndSanitised: a hand-edited or foreign file cannot
// grow the history past the caps or inject entries the runner never writes.
func TestKubeStateLoadIsBoundedAndSanitised(t *testing.T) {
	dir := t.TempDir()
	st := kubeStateFile{Version: kubeStateVersion, Totals: ScaleTotals{ScaleUps: 5, Since: "2026-11-01T00:00:00Z"}}
	for i := range kubeScaleEventCap + 50 {
		st.Events = append(st.Events, ScaleEvent{Time: "2026-12-01T10:00:00Z", TaskID: "t" + string(rune('a'+i%26)), Kind: ScaleKindUp, Reason: ScaleReasonFirstExec, DurationMS: int64(i)})
	}
	st.Events = append(st.Events,
		ScaleEvent{Time: "yesterday", TaskID: "a", Kind: ScaleKindUp, Reason: "x"},
		ScaleEvent{Time: "2026-12-01T10:00:00Z", TaskID: "../etc", Kind: ScaleKindUp, Reason: "x"},
		ScaleEvent{Time: "2026-12-01T10:00:00Z", TaskID: "a", Kind: "rm -rf", Reason: "x"},
		ScaleEvent{Time: "2026-12-01T10:00:00Z", TaskID: "a", Kind: ScaleKindUp, Reason: "x", DurationMS: -1},
	)
	for i := range kubeColdStartCap + 7 {
		st.ColdStartsMS = append(st.ColdStartsMS, int64(i))
	}
	st.ColdStartsMS = append(st.ColdStartsMS, -5)
	raw, _ := json.Marshal(st)
	if err := os.WriteFile(filepath.Join(dir, kubeStateFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	_, b, _ := newStateBackend(t, dir, nil)
	res, _ := b.Status(context.Background())
	if n := len(res.Scaling.Events); n != kubeScaleEventCap {
		t.Fatalf("events = %d", n)
	}
	if last := res.Scaling.Events[len(res.Scaling.Events)-1]; last.DurationMS != kubeScaleEventCap+49 {
		t.Fatalf("kept the wrong end of the history: %+v", last)
	}
	if res.Scaling.ColdStart.Count != kubeColdStartCap || res.Scaling.ColdStart.LastMS != kubeColdStartCap+6 {
		t.Fatalf("cold start = %+v", res.Scaling.ColdStart)
	}
	if res.Scaling.Totals.ScaleUps != 5 || res.Scaling.Totals.Since != "2026-11-01T00:00:00Z" {
		t.Fatalf("totals = %+v", res.Scaling.Totals)
	}
}

// TestKubeStateConcurrentSaves races debounced saves, explicit flushes and
// scale events: the file on disk is always complete and the last flush wins.
func TestKubeStateConcurrentSaves(t *testing.T) {
	old := kubeStateDebounce
	kubeStateDebounce = time.Millisecond
	t.Cleanup(func() { kubeStateDebounce = old })
	dir := t.TempDir()
	_, b, _ := newStateBackend(t, dir, nil)
	path := filepath.Join(dir, kubeStateFileName)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 40 {
			mustExec(t, b, "t"+string(rune('a'+i%5)))
			_ = b.FlushState()
		}
	}()
	for {
		select {
		case <-done:
			if err := b.FlushState(); err != nil {
				t.Fatal(err)
			}
			st, err := readKubeState(path)
			if err != nil || len(st.Events) != 5 || st.Totals.ScaleUps != 5 {
				t.Fatalf("final state %+v %v", st, err)
			}
			return
		default:
			if _, err := os.Stat(path); err == nil {
				if _, err := readKubeState(path); err != nil {
					t.Fatalf("partial state file: %v", err)
				}
			}
		}
	}
}

// TestKubeStateNewestSnapshotWins: a flush that took its snapshot first must
// not overwrite a newer one written by a later flush (writes are serialised
// from snapshot to rename).
func TestKubeStateNewestSnapshotWins(t *testing.T) {
	dir := t.TempDir()
	_, b, _ := newStateBackend(t, dir, nil)
	mustExec(t, b, "a")
	release := make(chan struct{})
	var calls atomic.Int32
	b.testHook = func(point, _ string) {
		// Only the first flush parks; the second must not block here.
		if point == "state-snapshot" && calls.Add(1) == 1 {
			<-release
		}
	}
	old := make(chan error, 1)
	go func() { old <- b.FlushState() }()
	time.Sleep(50 * time.Millisecond) // the first flush is parked after its snapshot
	mustExec(t, b, "b")
	newer := make(chan error, 1)
	go func() { newer <- b.FlushState() }()
	time.Sleep(100 * time.Millisecond)
	close(release)
	if err := <-old; err != nil {
		t.Fatal(err)
	}
	if err := <-newer; err != nil {
		t.Fatal(err)
	}
	b.testHook = nil
	st, err := readKubeState(filepath.Join(dir, kubeStateFileName))
	if err != nil || len(st.Events) != 2 {
		t.Fatalf("state on disk has %d events (want the newest snapshot, 2): %v", len(st.Events), err)
	}
}
