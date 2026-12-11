package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// After the profile bound to the goal decomposer refuses, the decomposition
// retries on what the role would use without the binding (here the global
// profile), and only when that is a different profile.
func TestGoalRefusalFallbackFromBoundProfileToGlobal(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	suffix := fmt.Sprint(time.Now().UnixNano())
	boundID, err := m.pg.SaveProfile(&db.LLMProfile{Name: "refusal-bound-" + suffix, Format: "anthropic", Model: "bound-model"})
	if err != nil {
		t.Fatal(err)
	}
	globalID, err := m.pg.SaveProfile(&db.LLMProfile{Name: "refusal-global-" + suffix, Format: "openai", Model: "global-model"})
	if err != nil {
		t.Fatal(err)
	}
	prev, err := m.pg.GetAgentByKey("goals")
	if err != nil || prev == nil {
		t.Fatalf("goals agent: %v", err)
	}
	t.Cleanup(func() {
		_ = m.pg.SetAgentLLMProfile("goals", prev.LLMProfileID)
		_ = m.pg.DeleteProfile(boundID)
		_ = m.pg.DeleteProfile(globalID)
	})
	if err := m.pg.SetAgentLLMProfile("goals", &boundID); err != nil {
		t.Fatal(err)
	}
	created, err := m.CreateTask("goal refusal fallback", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskNum, _ := parseTaskID(created.ID)
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskNum) })
	task, ok := m.Task(created.ID)
	if !ok {
		t.Fatal("task not loaded")
	}

	boundProv, globalProv := &scriptedLLMProvider{}, &scriptedLLMProvider{}
	s := &Server{m: m, provByProfile: map[int64]*provEntry{
		boundID:  {prov: boundProv},
		globalID: {prov: globalProv},
	}}
	s.llmOn, s.llmProv, s.llmHealthProfileID = true, globalProv, globalID
	current := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "goals"}

	sel, err := current.currentFor(t.Context())
	if err != nil || sel.provider != boundProv {
		t.Fatalf("bound role must resolve to the bound profile first: sel=%+v err=%v", sel, err)
	}
	_, fb, from, to, ok := s.goalRefusalFallback(t.Context(), task, current)
	if !ok || fb == nil || !fb.skipBinding {
		t.Fatalf("expected a fallback runtime that skips the binding, got ok=%v fb=%+v", ok, fb)
	}
	if !strings.Contains(from, fmt.Sprintf("#%d", boundID)) || !strings.Contains(to, fmt.Sprintf("#%d", globalID)) {
		t.Fatalf("labels from=%q to=%q", from, to)
	}
	fsel, err := fb.currentFor(t.Context())
	if err != nil || fsel.provider != globalProv {
		t.Fatalf("fallback must resolve to the global profile: sel=%+v err=%v", fsel, err)
	}

	// The global profile is the refusing profile itself: nothing else to try.
	s.llmHealthProfileID = boundID
	if _, _, _, _, ok := s.goalRefusalFallback(t.Context(), task, current); ok {
		t.Fatal("no fallback when the role would land on the same profile")
	}

	// An unbound role on the global profile, with no task chain: no fallback.
	s.llmHealthProfileID = globalID
	if err := m.pg.SetAgentLLMProfile("goals", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, ok := s.goalRefusalFallback(t.Context(), task, current); ok {
		t.Fatal("no fallback for an unbound role without a task chain")
	}
}
