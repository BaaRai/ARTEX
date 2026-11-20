package agent

import (
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// seedTranscript writes one message record into the session's main transcript.
func seedTranscript(t *testing.T, store *transcript.Store, sid, text string) {
	t.Helper()
	rec := transcript.Record{
		SessionID: sid,
		Timestamp: "2026-11-20T00:00:00Z",
		Type:      "message",
		Message:   &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock(text)}},
	}
	if err := store.Append(store.MainPath(sid), rec); err != nil {
		t.Fatal(err)
	}
}

// overflowArchives lists the archived-main-transcript names for sid in dir.
func overflowArchives(dir, sid string) []string {
	var out []string
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	prefix := sid + ".jsonl.noa-overflow-"
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), prefix) {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func TestNoaOverflowMarkerLifecycle(t *testing.T) {
	workDir := t.TempDir()
	storeDir := filepath.Join(workDir, "sessions")
	store := transcript.NewStore(storeDir)
	const sid = "exp9-worker-i42"

	// No marker yet: clear must report no-op.
	if clearNoaOverflow(workDir, store, sid) {
		t.Fatal("clear without a marker reported a recovery")
	}

	seedTranscript(t, store, sid, strings.Repeat("bloat ", 500))
	if err := store.Append(store.AgentPath(sid, "subz"), transcript.Record{
		SessionID: sid, AgentID: "subz", IsSidechain: true, Timestamp: "2026-11-20T00:00:00Z", Type: "message",
		Message: &llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock("side")}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(workDir, "noa", sid), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "noa", sid, "state.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	markNoaOverflow(workDir, sid)
	marker := filepath.Join(workDir, "noa", sid+".noa-budget-exceeded")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("marker missing after mark: %v", err)
	}

	if !clearNoaOverflow(workDir, store, sid) {
		t.Fatal("clear with a marker reported no-op")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("marker must be removed by clear")
	}
	if _, err := os.Stat(store.MainPath(sid)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("main transcript must be archived away by clear")
	}
	archives := overflowArchives(storeDir, sid)
	if len(archives) != 1 {
		t.Fatalf("want exactly 1 overflow archive, got %v", archives)
	}
	b, err := os.ReadFile(filepath.Join(storeDir, archives[0]))
	if err != nil || !strings.Contains(string(b), "bloat") {
		t.Fatalf("archive lost the original transcript content: %v %q", err, b)
	}
	if _, err := os.Stat(filepath.Join(storeDir, sid)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("sidechain directory must be removed")
	}
	if _, err := os.Stat(filepath.Join(workDir, "noa", sid)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("noa archive directory must be removed")
	}

	// Idempotent: nothing marked, nothing to do.
	if clearNoaOverflow(workDir, store, sid) {
		t.Fatal("second clear must be a no-op")
	}

	// Churn cap: several consecutive overflows collapse to the newest keep-most
	// archives. Real unixnano names sort chronologically, so the two survivors
	// must be the last two generated.
	for i := 0; i < 4; i++ {
		seedTranscript(t, store, sid, "again")
		markNoaOverflow(workDir, sid)
		if !clearNoaOverflow(workDir, store, sid) {
			t.Fatalf("churn %d: clear reported no-op", i+1)
		}
	}
	archives = overflowArchives(storeDir, sid)
	if len(archives) != 2 {
		t.Fatalf("churn cap failed: want exactly 2 newest archives, got %v", archives)
	}
}

func TestClearNoaOverflowWithoutTranscriptStore(t *testing.T) {
	workDir := t.TempDir()
	const sid = "exp1-worker-i1"
	if err := os.MkdirAll(filepath.Join(workDir, "noa", sid), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workDir, "noa", sid, "state.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	markNoaOverflow(workDir, sid)

	if !clearNoaOverflow(workDir, nil, sid) {
		t.Fatal("clear with nil store must still consume the marker")
	}
	if _, err := os.Stat(filepath.Join(workDir, "noa", sid)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("noa archive directory must be removed even without a store")
	}
	if clearNoaOverflow(workDir, nil, sid) {
		t.Fatal("second clear must be a no-op")
	}
}

// A worker run refused by the NOA budget gate marks its session; the rerun
// archives the bloated session state BEFORE resume so the intent restarts
// fresh instead of failing the same deterministic way forever. Neither run
// reaches the provider (the gate refuses before transport): zero spend.
func TestWorkerNoaBudgetOverflowMarksAndRecoversOnRerun(t *testing.T) {
	f := newSessionFixture(t)
	sid := WorkerSessionID(f.expID, f.intentID)
	workDir := t.TempDir()
	store := transcript.NewStore(filepath.Join(workDir, "sessions"))
	seedTranscript(t, store, sid, "pre-existing history of a long-lived session")

	inner := &countingProvider{}
	w := NewWorker(inner, "test-model", workDir, store, 2000, 3)
	w.SetNoaEnabled(func() bool { return true })

	reason, _, err := w.Execute(t.Context(), "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil)
	if reason != harness.ReasonModelError || !errors.Is(err, ErrNoaBudget) || inner.calls != 0 {
		t.Fatalf("run1: reason=%q err=%v provider calls=%d; want model_error wrapping ErrNoaBudget, no call", reason, err, inner.calls)
	}
	marker := filepath.Join(workDir, "noa", sid+".noa-budget-exceeded")
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("run1 must leave the budget-overflow marker: %v", err)
	}
	if _, err := os.Stat(store.MainPath(sid)); err != nil {
		t.Fatalf("bloated transcript must still be in place after run1: %v", err)
	}

	// The operator (or engine) reruns the same intent while the refusal is still
	// deterministic (NOA on, same budget): the gate refuses provider-free AGAIN
	// and re-marks for the next attempt — what changed is that resume no longer
	// replays the bloated transcript. Pre-fix, resumeSession reloaded it and the
	// next run failed the exact same way on the same bloat.
	reason, _, err = w.Execute(t.Context(), "work#1", f.expID, nil, f.ts, f.intent, passHooks{}, nil, nil, nil)
	if reason != harness.ReasonModelError || !errors.Is(err, ErrNoaBudget) || inner.calls != 0 {
		t.Fatalf("run2: reason=%q err=%v provider calls=%d; deterministic refusal must stay provider-free", reason, err, inner.calls)
	}
	archives := overflowArchives(filepath.Join(workDir, "sessions"), sid)
	if len(archives) != 1 {
		t.Fatalf("run2 must archive exactly the one pre-existing session state, got %v", archives)
	}
	data, rerr := os.ReadFile(filepath.Join(workDir, "sessions", archives[0]))
	if rerr != nil || !strings.Contains(string(data), "pre-existing history of a long-lived session") {
		t.Fatalf("archive must hold the bloated transcript as evidence (err=%v): %.200s", rerr, data)
	}
	// Whatever the fresh run left at the original path must NOT carry the bloat
	// forward into future resumes.
	if cur, cerr := os.ReadFile(store.MainPath(sid)); !errors.Is(cerr, os.ErrNotExist) && strings.Contains(string(cur), "pre-existing history of a long-lived session") {
		t.Fatalf("resumed session must start fresh; the original path still replays the bloat: %.200s", cur)
	}
	if _, merr := os.Stat(marker); merr != nil {
		t.Fatalf("a still-deterministic refusal must re-mark for the next attempt (idempotent): %v", merr)
	}
}
