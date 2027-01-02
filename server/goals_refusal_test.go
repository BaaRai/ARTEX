package server

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
)

// A refused goal decomposition ends with ErrGoalDecompositionRefused, and no
// other profile gets the task goal: not from the task chain, not from a pool, and
// not after repeated refusals. Any other error still fails over.
func TestCreateGoalsRefusalStaysOnProfile(t *testing.T) {
	refused := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SEMessageDelta, StopReason: "refusal"}}}
	rejected := &scriptedLLMProvider{err: errors.New(`openai: status 400: {"error":{"code":"content_policy_violation","message":"private provider text"}}`)}
	inStream := &scriptedLLMProvider{err: errors.New(`openai: stream error: {"code":"content_filter","message":"private provider text"}`)}
	noQuota := &scriptedLLMProvider{err: errors.New("openai: code=insufficient_quota status=429")}
	for _, route := range []string{"task chain", "global pool", "bound pool"} {
		for _, tc := range []struct {
			name     string
			first    *scriptedLLMProvider
			failover bool
		}{
			{"refusal stop reason", refused, false},
			{"refusal as HTTP 400", rejected, false},
			{"refusal as stream error", inStream, false},
			{"no quota", noQuota, true},
		} {
			t.Run(route+"/"+tc.name, func(t *testing.T) {
				defer withZeroRetryBackoff()()
				resetLLMFailStreaksForTest()
				t.Cleanup(resetLLMFailStreaksForTest)
				m, err := NewManager(t.TempDir(), "")
				if err != nil {
					db.SkipPGUnavailable(t, err)
				}
				t.Cleanup(func() { _ = m.Close() }) // registered first, so it runs after the fixture cleanups
				if m.pg == nil {
					db.SkipNoPG(t)
				}
				ctx, cancel := context.WithCancel(context.Background())
				s := New(ctx, m, "", m.dir, m.dir)
				t.Cleanup(func() { stopTestServer(t, s, cancel) })

				first := &scriptedLLMProvider{events: tc.first.events, err: tc.first.err}
				other := &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "Done."}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}}}
				cfg := agent.Config{Stream: true}
				var ids []int64
				for i, prov := range []llm.Provider{first, other} {
					id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("refusal-%d-%d", time.Now().UnixNano(), i), Format: "openai", Model: "test"})
					if err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
					ids = append(ids, id)
					s.provCacheMu.Lock()
					s.provByProfile[id] = &provEntry{prov: prov, cfg: cfg, checkedGen: s.provCacheGen}
					s.provCacheMu.Unlock()
				}
				pool := llmpool.New([]*llmpool.Member{
					{ID: ids[0], Rank: llmpool.RankActive, Prov: first},
					{ID: ids[1], Prov: other},
				}, nil)
				prev, err := m.pg.GetAgentByKey("goals")
				if err != nil || prev == nil {
					t.Fatalf("goals agent: %v", err)
				}
				t.Cleanup(func() { _ = m.pg.SetAgentLLMProfile("goals", prev.LLMProfileID) })
				var opts db.TaskCreateOptions
				var binding *int64
				switch route {
				case "task chain":
					opts.LLMProfileIDs = ids
				case "global pool":
					s.cfgMu.Lock()
					s.llmOn, s.llmProv, s.llmCfg, s.llmHealthProfileID = true, pool, cfg, ids[0]
					s.cfgMu.Unlock()
				case "bound pool":
					binding = &ids[0]
					s.provCacheMu.Lock()
					s.provByProfile[ids[0]].prov = pool
					s.provCacheMu.Unlock()
				}
				if err := m.pg.SetAgentLLMProfile("goals", binding); err != nil {
					t.Fatal(err)
				}
				task, err := m.CreateTaskWithOptions("", "Find SQLi on app.example.com", opts)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

				if tc.failover {
					if _, err := s.createGoals(ctx, task, nil); errors.Is(err, agent.ErrGoalDecompositionRefused) {
						t.Fatalf("a quota error was reported as a refusal: %v", err)
					}
					if other.calls == 0 {
						t.Fatal("a quota error no longer fails over")
					}
					return
				}
				// More attempts than the failure streak that advances a task chain.
				for range llmFailStreakThreshold + 1 {
					calls := first.calls
					goals, err := s.createGoals(ctx, task, nil)
					if len(goals) != 0 || !errors.Is(err, agent.ErrGoalDecompositionRefused) {
						t.Fatalf("goals=%+v err=%v, want ErrGoalDecompositionRefused", goals, err)
					}
					if strings.Contains(err.Error(), "private provider text") {
						t.Fatalf("the error shows the text of the provider: %v", err)
					}
					if first.calls != calls+1 {
						t.Fatalf("the refused request was sent %d times", first.calls-calls)
					}
				}
				if other.calls != 0 {
					t.Fatalf("another profile got the refused request %d times", other.calls)
				}
			})
		}
	}
}
