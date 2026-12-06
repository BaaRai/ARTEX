package server

import (
	"context"
	"iter"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	normallm "github.com/Autumn-27/norma/llm"
)

// T5 (onda 5.3) pins for wireTaskAssessment: injection sets the planner block,
// TAREFA.md lands in the planner's own run dir at 0600 with the pinned shape,
// unchanged content never rewrites the file, ARTEX_ASSESSMENT=off silences
// everything, and the title falls back name -> description -> id.

type stubAssessProvider struct{}

func (stubAssessProvider) Complete(context.Context, normallm.CompletionRequest) (normallm.Message, string, normallm.Usage, error) {
	return normallm.Message{}, "end_turn", normallm.Usage{}, nil
}
func (stubAssessProvider) Stream(context.Context, normallm.CompletionRequest) iter.Seq2[normallm.StreamEvent, error] {
	return func(yield func(normallm.StreamEvent, error) bool) { yield(normallm.StreamEvent{}, context.Canceled) }
}

func newStubPlanner(t *testing.T) *agent.Planner {
	t.Helper()
	p := agent.NewPlanner(stubAssessProvider{}, "test-model", t.TempDir(), nil, 100000, 4)
	p.SetNonStreaming(func() bool { return true })
	return p
}

func testAssessment() db.Assessment {
	return db.Assessment{
		RiskAreas:  "core payment path",
		AvoidLists: []db.AvoidItem{{Kind: "window", Value: "Fri 02:00-04:00", Note: "batch window"}},
		KnownCreds: []db.CredItem{{Role: "admin", Username: "svc_admin", Note: "token tok_live_x"}},
	}
}

func TestWireTaskAssessmentInjectsAndWritesBrief(t *testing.T) {
	pg, tid, s := assessmentRouteServer(t)
	ctx := context.Background()
	a := testAssessment()
	if err := pg.UpsertTaskAssessment(ctx, tid, a); err != nil {
		t.Fatal(err)
	}
	idStr := strconv.FormatInt(tid, 10)
	tt := &Task{ID: idStr, Name: "Payment sweep", Description: "ignored when named", Goal: "find the money bug"}

	pl := newStubPlanner(t)
	s.wireTaskAssessment(tt, pl)

	// Planner block = the rendered Brief.
	if got := pl.AssessmentBlock(); got != a.Brief() {
		t.Fatalf("planner block mismatch:\n got=%q\nwant=%q", got, a.Brief())
	}

	// TAREFA.md in the planner's run dir, 0600, pinned shape.
	path := filepath.Join(pl.RunDir(tid), "TAREFA.md")
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("TAREFA.md missing (%v)", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("perm = %o, want 600", perm)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.HasPrefix(content, "# TAREFA — Payment sweep\n") {
		t.Fatalf("header wrong:\n%s", content)
	}
	if !strings.Contains(content, "\n**Goal:** find the money bug\n") {
		t.Fatalf("goal line wrong:\n%s", content)
	}
	for _, frag := range []string{"### Risk areas\ncore payment path", "- [window] Fri 02:00-04:00 — batch window", "- admin / svc_admin"} {
		if !strings.Contains(content, frag) {
			t.Fatalf("brief fragment %q missing:\n%s", frag, content)
		}
	}

	// Second wiring with unchanged guidance: file untouched (mtime preserved).
	mtime1 := st.ModTime()
	time.Sleep(60 * time.Millisecond)
	s.wireTaskAssessment(tt, pl)
	st2, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !st2.ModTime().Equal(mtime1) {
		t.Fatalf("unchanged content rewrote the file: mtime %v -> %v", mtime1, st2.ModTime())
	}

	// Guidance changed -> injected block updates AND the file is rewritten.
	b := a
	b.RiskAreas = "core payment path + ledger"
	if err := pg.UpsertTaskAssessment(ctx, tid, b); err != nil {
		t.Fatal(err)
	}
	s.wireTaskAssessment(tt, pl)
	if got := pl.AssessmentBlock(); !strings.Contains(got, "+ ledger") {
		t.Fatalf("updated block missing new risk area:\n%s", got)
	}
	raw2, _ := os.ReadFile(path)
	if !strings.Contains(string(raw2), "core payment path + ledger") {
		t.Fatalf("TAREFA.md not refreshed:\n%s", raw2)
	}
}

func TestWireTaskAssessmentAbsentOffAndFallbacks(t *testing.T) {
	// Task without an assessment: nothing injected, no file written.
	_, tid, s := assessmentRouteServer(t)
	pl := newStubPlanner(t)
	tt := &Task{ID: strconv.FormatInt(tid, 10), Name: "No guidance"}
	s.wireTaskAssessment(tt, pl)
	if got := pl.AssessmentBlock(); got != "" {
		t.Fatalf("block injected without guidance: %q", got)
	}
	if _, err := os.Stat(filepath.Join(pl.RunDir(tid), "TAREFA.md")); !os.IsNotExist(err) {
		t.Fatalf("TAREFA.md should not exist, stat err=%v", err)
	}

	// Kill switch: ARTEX_ASSESSMENT=off wins over an existing assessment.
	pg, tid2, s2 := assessmentRouteServer(t)
	if err := pg.UpsertTaskAssessment(context.Background(), tid2, testAssessment()); err != nil {
		t.Fatal(err)
	}
	t2 := &Task{ID: strconv.FormatInt(tid2, 10), Name: "Off switch"}
	pl2 := newStubPlanner(t)
	s2.wireTaskAssessment(t2, pl2) // default inject: sanity
	if pl2.AssessmentBlock() == "" {
		t.Fatal("default mode must inject")
	}
	t.Setenv("ARTEX_ASSESSMENT", "OFF")
	pl3 := newStubPlanner(t)
	s2.wireTaskAssessment(t2, pl3)
	if pl3.AssessmentBlock() != "" {
		t.Fatalf("off mode injected %q", pl3.AssessmentBlock())
	}

	// Unnamed task: title falls back to the description; empty goal omits the line.
	// (Reset the kill switch first — t.Setenv lives until the test ends.)
	t.Setenv("ARTEX_ASSESSMENT", "")
	_, tid3, s3 := assessmentRouteServer(t)
	if err := pg.UpsertTaskAssessment(context.Background(), tid3, testAssessment()); err != nil {
		t.Fatal(err)
	}
	t3 := &Task{ID: strconv.FormatInt(tid3, 10), Description: "sweep from the description", Goal: "  "}
	pl4 := newStubPlanner(t)
	s3.wireTaskAssessment(t3, pl4)
	raw, err := os.ReadFile(filepath.Join(pl4.RunDir(tid3), "TAREFA.md"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if !strings.HasPrefix(content, "# TAREFA — sweep from the description\n") {
		t.Fatalf("description fallback wrong:\n%s", content)
	}
	if strings.Contains(content, "**Goal:**") {
		t.Fatalf("whitespace-only goal must omit the goal line:\n%s", content)
	}
}
