package server

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// setBindFallback switches bound-profile fallback (and the pool it depends on)
// for one test.
func setBindFallback(t *testing.T, m *Manager, on bool) {
	t.Helper()
	prevPool, prevBind := m.LLMPoolEnabled(), m.LLMPoolBindFallback()
	t.Cleanup(func() {
		_ = m.SetLLMPoolEnabled(prevPool)
		_ = m.pg.SetBool(settingLLMPoolBindFallback, prevBind)
	})
	if err := m.SetLLMPoolEnabled(on); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetBool(settingLLMPoolBindFallback, on); err != nil {
		t.Fatal(err)
	}
}

// goalTurnProvider replays one scripted reply per call (the last one repeats)
// and records how it was called.
type goalTurnProvider struct {
	turns     [][]llm.StreamEvent
	err       error // fails every call when set
	maxTokens []int
	streamed  int
	completed int
}

func (p *goalTurnProvider) next(req llm.CompletionRequest) []llm.StreamEvent {
	turn := p.turns[min(len(p.maxTokens), len(p.turns)-1)]
	p.maxTokens = append(p.maxTokens, req.MaxTokens)
	return turn
}

func (p *goalTurnProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.streamed++
		if p.err != nil {
			p.maxTokens = append(p.maxTokens, req.MaxTokens)
			yield(llm.StreamEvent{}, p.err)
			return
		}
		for _, ev := range p.next(req) {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *goalTurnProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.completed++
	if p.err != nil {
		p.maxTokens = append(p.maxTokens, req.MaxTokens)
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	acc := llm.NewAccumulator()
	for _, ev := range p.next(req) {
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func goalToolTurn(name, input string) []llm.StreamEvent {
	return []llm.StreamEvent{
		{Type: llm.SEToolUseStart, ToolID: "call_" + name, ToolName: name},
		{Type: llm.SEToolInputJSON, Text: input},
		{Type: llm.SEMessageDelta, StopReason: "tool_use"},
	}
}

// createGoals reruns a refused decomposition on the other profile with that
// profile's own streaming mode and output cap, not those of the refusing one,
// and does not rerun it once the refused attempt has called a tool. The rerun
// stays on that profile: when its quota is used up, neither the refusing profile
// nor another one gets the request with its settings.
func TestCreateGoalsRefusalFallback(t *testing.T) {
	refusal := []llm.StreamEvent{{Type: llm.SEMessageDelta, StopReason: "refusal"}}
	done := []llm.StreamEvent{{Type: llm.SETextDelta, Text: "Done."}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}
	constraints := goalToolTurn("set_constraints", `{"constraints":[{"type":"deny","text":"no brute forcing on app.example.com"}]}`)
	for _, tc := range []struct {
		name     string
		bound    bool // the refusing profile is bound to the role; else it heads the task chain
		first    [][]llm.StreamEvent
		fallback bool
		quota    bool  // the other profile has no quota left
		chain    []int // bound: the task chain, as indexes into the profiles (0 refusing, 1 other, 2 third)
		pool     []int // bound: the members of the global pool
	}{
		{name: "task chain", first: [][]llm.StreamEvent{refusal}, fallback: true},
		{name: "bound profile to global", bound: true, first: [][]llm.StreamEvent{refusal}, fallback: true},
		{name: "bound profile to global pool", bound: true, first: [][]llm.StreamEvent{refusal}, fallback: true, pool: []int{1, 0}},
		{name: "refused after a tool call", first: [][]llm.StreamEvent{constraints, refusal}},
		{name: "task chain, no quota", first: [][]llm.StreamEvent{refusal}, fallback: true, quota: true},
		{name: "bound profile to global, no quota", bound: true, first: [][]llm.StreamEvent{refusal}, fallback: true, quota: true},
		{name: "bound profile to task chain, no quota", bound: true, first: [][]llm.StreamEvent{refusal}, fallback: true, quota: true, chain: []int{1, 0}},
		{name: "bound profile to longer task chain, no quota", bound: true, first: [][]llm.StreamEvent{refusal}, fallback: true, quota: true, chain: []int{1, 2, 0}},
		{name: "bound profile to global pool, no quota", bound: true, first: [][]llm.StreamEvent{refusal}, fallback: true, quota: true, pool: []int{1, 0}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				db.SkipPGUnavailable(t, err)
			}
			t.Cleanup(func() { _ = m.Close() })
			if m.pg == nil {
				db.SkipNoPG(t)
			}
			ctx, cancel := context.WithCancel(context.Background())
			s := New(ctx, m, "", m.dir, m.dir)
			t.Cleanup(func() { stopTestServer(t, s, cancel) })

			refusing := &goalTurnProvider{turns: tc.first}
			other := &goalTurnProvider{turns: [][]llm.StreamEvent{goalToolTurn("set_goals", `{"goals":[{"text":"Find SQLi on app.example.com"}]}`), done}}
			third := &goalTurnProvider{turns: other.turns}
			if tc.quota {
				other.err = errors.New("openai: code=insufficient_quota status=429")
			}
			refusingCfg := agent.Config{Stream: true, MaxTokens: 1111}
			otherCfg := agent.Config{Stream: false, MaxTokens: 2222}
			var ids []int64
			entries := []*provEntry{{prov: refusing, cfg: refusingCfg}, {prov: other, cfg: otherCfg}, {prov: third, cfg: agent.Config{Stream: true, MaxTokens: 3333}}}
			for i, e := range entries {
				id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("refusal-e2e-%d-%d", time.Now().UnixNano(), i), Format: "openai", Model: "test"})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
				ids = append(ids, id)
				s.provCacheMu.Lock()
				e.checkedGen = s.provCacheGen
				s.provByProfile[id] = e
				s.provCacheMu.Unlock()
			}
			prev, err := m.pg.GetAgentByKey("goals")
			if err != nil || prev == nil {
				t.Fatalf("goals agent: %v", err)
			}
			t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("goals", prev.LLMProfileID) })
			opts, binding := db.TaskCreateOptions{LLMProfileIDs: ids[:2]}, (*int64)(nil)
			if tc.bound {
				opts, binding = db.TaskCreateOptions{}, &ids[0]
				for _, i := range tc.chain {
					opts.LLMProfileIDs = append(opts.LLMProfileIDs, ids[i])
				}
				setBindFallback(t, m, true)
				s.cfgMu.Lock()
				s.llmOn, s.llmProv, s.llmCfg, s.llmHealthProfileID = true, other, otherCfg, ids[1]
				if len(tc.pool) > 0 {
					var members []*llmpool.Member
					for _, i := range tc.pool {
						members = append(members, &llmpool.Member{ID: ids[i], Rank: -len(members), Prov: entries[i].prov})
					}
					s.llmProv = llmpool.New(members, nil)
				}
				s.cfgMu.Unlock()
			}
			if err := m.pg.SetAgentLLMProfile("goals", binding); err != nil {
				t.Fatal(err)
			}
			task, err := m.CreateTaskWithOptions("", "Find SQLi on app.example.com", opts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

			goals, err := s.createGoals(ctx, task, nil)
			if refusing.streamed != len(tc.first) || refusing.completed != 0 || refusing.maxTokens[0] != refusingCfg.MaxTokens {
				t.Errorf("refusing profile: streamed=%d completed=%d caps=%v", refusing.streamed, refusing.completed, refusing.maxTokens)
			}
			if !tc.fallback {
				if !errors.Is(err, agent.ErrGoalDecompositionRefusedAfterTools) || len(other.maxTokens) != 0 {
					t.Fatalf("want no rerun after a tool call, got err=%v, %d calls to the other profile", err, len(other.maxTokens))
				}
				return
			}
			if tc.quota {
				if err == nil || !strings.Contains(err.Error(), "insufficient_quota") || len(goals) != 0 {
					t.Errorf("want the quota error of the fallback profile, got goals=%+v err=%v", goals, err)
				}
				if len(third.maxTokens) != 0 {
					t.Errorf("a third profile got the request with caps %v", third.maxTokens)
				}
			} else if err != nil || len(goals) != 1 {
				t.Fatalf("goals=%+v err=%v", goals, err)
			}
			if other.streamed != 0 || other.completed == 0 {
				t.Fatalf("fallback ignored its own non-streaming mode: streamed=%d completed=%d", other.streamed, other.completed)
			}
			for _, got := range other.maxTokens {
				if got != otherCfg.MaxTokens {
					t.Fatalf("fallback output caps = %v, want %d", other.maxTokens, otherCfg.MaxTokens)
				}
			}
		})
	}
}

// After the profile bound to the goal decomposer refuses, the decomposition
// retries on what the role would use without the binding (here the global
// profile), and only when that is a different profile.
func TestGoalRefusalFallbackFromBoundProfileToGlobal(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = m.Close() }) // registered first, so it runs after the fixture cleanups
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

	// Bound-profile fallback is off: the binding is exclusive.
	setBindFallback(t, m, false)
	if _, _, _, _, ok := s.goalRefusalFallback(t.Context(), task, current); ok {
		t.Fatal("a bound profile must stay exclusive while bound-profile fallback is off")
	}

	setBindFallback(t, m, true)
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

	// The same with the global provider behind a failover pool, which has no
	// health profile id: its head decides.
	s.llmHealthProfileID = globalID
	bound := &llmpool.Member{ID: boundID, Rank: llmpool.RankActive, Prov: boundProv}
	global := &llmpool.Member{ID: globalID, Prov: globalProv}
	s.llmProv = llmpool.New([]*llmpool.Member{bound, global}, nil)
	if _, _, _, _, ok := s.goalRefusalFallback(t.Context(), task, current); ok {
		t.Fatal("no fallback to a pool whose head is the refusing profile")
	}
	s.llmProv = llmpool.New([]*llmpool.Member{global, bound}, nil)
	if _, _, _, to, ok := s.goalRefusalFallback(t.Context(), task, current); !ok || !strings.Contains(to, fmt.Sprintf("#%d", globalID)) {
		t.Fatalf("a pool led by another profile must be used: to=%q ok=%v", to, ok)
	}
	s.llmProv = globalProv

	// An unbound role on the global profile, with no task chain: no fallback.
	s.llmHealthProfileID = globalID
	if err := m.pg.SetAgentLLMProfile("goals", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, ok := s.goalRefusalFallback(t.Context(), task, current); ok {
		t.Fatal("no fallback for an unbound role without a task chain")
	}
}
