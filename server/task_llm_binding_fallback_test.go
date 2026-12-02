package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// B2: a role whose provider comes from an Agent binding resolves with
// selection.profileID == 0, so a quota exhaustion used to surface verbatim and
// kill the run — the task chain below the binding never got a chance. The fix:
// a pre-commit/quota failure on a binding-exposed source excludes that binding
// (per task+role) and replays the logical call against the next resolution
// level (task chain → global).

func TestStreamBoundProfileQuotaExhaustionFallsBackToChain(t *testing.T) {
	t.Parallel()
	quota := errors.New("anthropic: status 402: insufficient credit balance")
	bound := &scriptedLLMProvider{err: quota} // nothing committed before the error
	chain := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "via-chain"}}}
	bindingID := int64(11)
	armed := 0
	excludes := 0
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			if armed == 0 {
				return taskLLMSelection{profileID: 0, healthProfileID: 11, bindingID: bindingID, provider: bound}, nil
			}
			return taskLLMSelection{profileID: 22, healthProfileID: 22, provider: chain}, nil
		},
		excludeBinding: func(id int64) {
			if id != bindingID {
				t.Fatalf("excluded binding id=%d, want %d", id, bindingID)
			}
			excludes++
			armed = 1
		},
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Text != "via-chain" {
		t.Fatalf("expected the replayed chain output, got %+v", events)
	}
	if excludes != 1 || bound.calls != 1 || chain.calls != 1 {
		t.Fatalf("excludes=%d bound.calls=%d chain.calls=%d", excludes, bound.calls, chain.calls)
	}
}

// Non-quota failures on a bound profile keep today's semantics: surfaced
// verbatim, no exclusion, no rotation (streak escalation #99 is chain-only).
func TestStreamBoundProfileNonQuotaErrorDoesNotFallBack(t *testing.T) {
	t.Parallel()
	bound := &scriptedLLMProvider{err: errors.New("anthropic: status 500: internal server error")}
	excludes := 0
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			return taskLLMSelection{profileID: 0, healthProfileID: 11, bindingID: 11, provider: bound}, nil
		},
		excludeBinding: func(int64) { excludes++ },
	}

	_, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if err == nil || err.Error() != "anthropic: status 500: internal server error" {
		t.Fatalf("error=%v", err)
	}
	if excludes != 0 {
		t.Fatalf("non-quota error excluded the binding %d times", excludes)
	}
}

// A mid-stream (committed) quota error must not replay on another source —
// the same no-duplication rule as the chain path: the error surfaces after the
// partial output, no exclusion is armed.
func TestStreamBoundProfileMidStreamQuotaDoesNotReplay(t *testing.T) {
	t.Parallel()
	quota := errors.New("openai: code=insufficient_quota status=429")
	bound := &scriptedLLMProvider{
		events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "partial"}},
		err:    quota,
	}
	chain := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "never"}}}
	armed := 0
	excludes := 0
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			if armed == 0 {
				return taskLLMSelection{profileID: 0, healthProfileID: 11, bindingID: 11, provider: bound}, nil
			}
			return taskLLMSelection{profileID: 22, healthProfileID: 22, provider: chain}, nil
		},
		excludeBinding: func(int64) { excludes++; armed = 1 },
	}

	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks))
	if len(events) != 1 || events[0].Text != "partial" || err == nil {
		t.Fatalf("mid-stream result events=%+v err=%v", events, err)
	}
	if excludes != 0 || chain.calls != 0 {
		t.Fatalf("committed output must not trigger fallback: excludes=%d chain.calls=%d", excludes, chain.calls)
	}
}

func TestCompleteBoundProfileQuotaExhaustionFallsBackToChain(t *testing.T) {
	t.Parallel()
	quota := errors.New("billing_not_active")
	bound := &scriptedLLMProvider{err: quota}
	chain := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "done"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}}
	bindingID := int64(31)
	armed := 0
	excludes := 0
	hooks := taskLLMStreamHooks{
		current: func(context.Context) (taskLLMSelection, error) {
			if armed == 0 {
				return taskLLMSelection{profileID: 0, healthProfileID: 31, bindingID: bindingID, provider: bound}, nil
			}
			return taskLLMSelection{profileID: 32, healthProfileID: 32, provider: chain}, nil
		},
		excludeBinding: func(id int64) {
			if id != bindingID {
				t.Fatalf("excluded binding id=%d, want %d", id, bindingID)
			}
			excludes++
			armed = 1
		},
	}

	_, sr, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooks)
	if err != nil {
		t.Fatal(err)
	}
	if sr == "" {
		t.Fatal("expected the fallback reply stop reason")
	}
	if excludes != 1 || bound.calls != 1 || chain.calls != 1 {
		t.Fatalf("excludes=%d bound.calls=%d chain.calls=%d", excludes, bound.calls, chain.calls)
	}
}

// currentFor honors the per (task, role) binding exclusion: while armed it
// skips the agent binding and serves the task chain; once cleared it returns
// to the binding.
func TestCurrentForSkipsExcludedAgentBinding(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	// Cleanups run LIFO: Close registers first so the deletes below still see
	// an open pool, and the unbind registers last so it releases the agents
	// reference before DeleteProfile hits the FK. The unbind is what keeps this
	// test from re-pointing every later worker dispatch in the shared test DB.
	t.Cleanup(func() { _ = m.Close() })

	prefix := fmt.Sprintf("b2-%d", time.Now().UnixNano())
	bindID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:   prefix + "-bind", Format: "openai", Model: "bind-model", APIKey: "k-bind",
	})
	if err != nil {
		t.Fatal(err)
	}
	chainID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:   prefix + "-chain", Format: "openai", Model: "chain-model", APIKey: "k-chain",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("b2 test", "goal", db.TaskCreateOptions{LLMProfileIDs: []int64{chainID}})
	if err != nil {
		_ = m.pg.DeleteProfile(bindID)
		_ = m.pg.DeleteProfile(chainID)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.pg.DeleteProfile(bindID)
		_ = m.pg.DeleteProfile(chainID)
	})
	if err := m.pg.SetAgentLLMProfile("worker", &bindID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("worker", nil) })

	s := &Server{m: m, provCache: newLLMProviderCache(), bindExcluded: map[bindExclusionKey]map[int64]bool{}}
	rt := &taskLLMRuntime{s: s, taskID: task.ID, agentKey: "worker"}

	sel, err := rt.currentFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sel.bindingID != bindID || sel.profileID != 0 {
		t.Fatalf("binding not honored: %+v", sel)
	}

	agentKey := rt.agentKey
	s.excludeBindSource(rt.taskID, agentKey, bindID)
	if !s.bindSourceExcluded(rt.taskID, agentKey, bindID) {
		t.Fatal("exclusion was not recorded")
	}
	// Another role must not inherit the exclusion.
	s2 := s.bindSourceExcluded(rt.taskID, "planner", bindID)
	if s2 {
		t.Fatal("exclusion leaked across agent keys")
	}

	sel, err = rt.currentFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sel.bindingID != 0 || sel.profileID != chainID {
		t.Fatalf("excluded binding did not fall through to the chain: %+v", sel)
	}

	s.clearBindExclusions(rt.taskID, agentKey)
	if got := s.bindSourceExcluded(rt.taskID, agentKey, bindID); got {
		t.Fatal("clearing removed nothing")
	}
	sel, err = rt.currentFor(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if sel.bindingID != bindID {
		t.Fatalf("binding did not come back after clear: %+v", sel)
	}
}
