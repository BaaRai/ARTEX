package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/transcript"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/budget"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmrec"
)

// budgetWire is the part of the GET /api/tasks/{id}/budget answer the tests read.
type budgetWire struct {
	Mode              string   `json:"mode"`
	Source            string   `json:"source"`
	ToolCallsExcluded []string `json:"tool_calls_excluded"`
	Task              struct {
		LLMCalls  int64 `json:"llm_calls"`
		ToolCalls int64 `json:"tool_calls"`
	} `json:"task"`
	TaskLimits struct {
		Tokens *int64 `json:"tokens"`
	} `json:"task_limits"`
	Intents []struct {
		ID     int64 `json:"id"`
		Tokens int64 `json:"tokens"`
	} `json:"intents"`
	IntentsTotal   int `json:"intents_total"`
	IntentsOmitted int `json:"intents_omitted"`
}

// waitEngineRuntimes waits for every task loop of e to return. The caller has cancelled the
// context the loops were started with.
func waitEngineRuntimes(e *Engine) {
	e.runtimeMu.Lock()
	rts := make([]*taskRuntime, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		rts = append(rts, rt)
	}
	e.runtimeMu.Unlock()
	for _, rt := range rts {
		rt.wg.Wait()
	}
}

// budgetAPIServer starts a server over the fixture manager and returns it with a bearer token.
// The server restores the fixture task's runtime, so its context ends with the test and the test
// waits for the loops to return: a planner round of a finished test must not outlive it and take
// a tool-process lease of a later test.
func budgetAPIServer(t *testing.T, f *budgetPGFixture) (*Server, string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s := New(ctx, f.m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() {
		cancel()
		waitEngineRuntimes(s.engine)
	})
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	return s, token
}

func getBudget(s *Server, token, taskID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+taskID+"/budget", nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func decodeBudget(t *testing.T, rec *httptest.ResponseRecorder) budgetWire {
	t.Helper()
	var out budgetWire
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("budget body is not JSON: %v: %s", err, rec.Body.String())
	}
	return out
}

func TestBudgetAPI(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	s, token := budgetAPIServer(t, f)

	t.Run("401 without a session", func(t *testing.T) {
		if rec := getBudget(s, "", task.ID); rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401: %s", rec.Code, rec.Body.String())
		}
	})

	t.Run("404 for an unknown task before any ledger work", func(t *testing.T) {
		s.engine.budget.loadSeed = func(context.Context, string, func() []db.UsageKey) (db.BudgetSeed, error) {
			t.Error("the seed query ran for an unknown task")
			return db.BudgetSeed{}, nil
		}
		t.Cleanup(func() { s.engine.budget.loadSeed = nil })
		before := s.engine.budgetLedgerCount()
		if rec := getBudget(s, token, "999999999"); rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404: %s", rec.Code, rec.Body.String())
		}
		if n := s.engine.budgetLedgerCount(); n != before {
			t.Fatalf("ledger count %d after a 404, want %d", n, before)
		}
	})

	t.Run("snapshot source for a task without a ledger, and nothing stored", func(t *testing.T) {
		// A task that was started has a ledger from its start; evict it to get the no-ledger case.
		s.engine.budgetEvict(task.ID)
		before := s.engine.budgetLedgerCount()
		for i := 0; i < 50; i++ {
			rec := getBudget(s, token, task.ID)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
			}
		}
		rec := getBudget(s, token, task.ID)
		if got := decodeBudget(t, rec); got.Source != "snapshot" {
			t.Fatalf("source = %q, want snapshot", got.Source)
		}
		if n := s.engine.budgetLedgerCount(); n != before {
			t.Fatalf("ledger count grew from %d to %d over GETs of a task without a ledger", before, n)
		}
	})

	t.Run("live ledger after hooked calls", func(t *testing.T) {
		calls := fixtureCalls(f.profile("api-a", db.LLMProfile{}), f.profile("api-b", db.LLMProfile{}))
		f.runCalls(task, calls)
		want := f.sums(task.ID)
		got := decodeBudget(t, getBudget(s, token, task.ID))
		if got.Source != "rehydrated" {
			t.Fatalf("source = %q, want rehydrated (seeded from the database, then metered)", got.Source)
		}
		if got.Task.LLMCalls != want.calls {
			t.Fatalf("task llm_calls = %d, want SUM(llm_usage) = %d", got.Task.LLMCalls, want.calls)
		}
		if got.TaskLimits.Tokens != nil {
			t.Fatalf("task_limits.tokens = %d, want null for an unlimited task", *got.TaskLimits.Tokens)
		}
	})

	t.Run("intents are cut to the top 20 by tokens", func(t *testing.T) {
		for i := 0; i < 25; i++ {
			s.engine.budgetOnUsage(usageRow(task.ID, int64(100+i), (i+1)*1000, 0))
		}
		got := decodeBudget(t, getBudget(s, token, task.ID))
		// fixture intents 0, 5 and 6, plus the 25 above
		if got.IntentsTotal != 28 || got.IntentsOmitted != 8 || len(got.Intents) != 20 {
			t.Fatalf("intents total=%d omitted=%d listed=%d, want 28, 8, 20",
				got.IntentsTotal, got.IntentsOmitted, len(got.Intents))
		}
		if got.Intents[0].ID != 124 || got.Intents[19].ID != 105 {
			t.Fatalf("listed intents start at %d and end at %d, want 124 and 105", got.Intents[0].ID, got.Intents[19].ID)
		}
	})

	t.Run("mode off answers mode only", func(t *testing.T) {
		t.Setenv(envBudgetMode, "off")
		off, offToken := budgetAPIServer(t, f)
		rec := getBudget(off, offToken, task.ID)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
		}
		if got := strings.TrimSpace(rec.Body.String()); got != `{"mode":"off"}` {
			t.Fatalf("body = %s, want {\"mode\":\"off\"}", got)
		}
		if n := off.engine.budgetLedgerCount(); n != 0 {
			t.Fatalf("mode off made %d ledgers", n)
		}
	})
}

// budgetSentinel must appear in no budget answer and in no budget log line.
const budgetSentinel = "sentinel-7f3a91-prompt-text"

// sentinelProvider answers with the sentinel as model output and reports fixed usage.
type sentinelProvider struct{ budgetFixtureProvider }

func (p *sentinelProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	out := llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(budgetSentinel)}}
	return out, "end_turn", llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
}

func TestBudgetHoldsNoContent(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	s, token := budgetAPIServer(t, f)
	readLog := captureBudgetLog(t)

	profile := f.profile("content", db.LLMProfile{})
	rec := llmrec.Wrap(&sentinelProvider{}, f.m.pg, "fixture-model", profile, "", "", func() bool { return false })
	ctx := transcript.WithSessionID(llmrec.WithTaskID(context.Background(), task.ID), fmt.Sprintf("exp%d-worker-i5", task.ExpID))
	req := llm.CompletionRequest{Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.TextBlock(budgetSentinel)}}}}
	if _, _, _, err := rec.Complete(ctx, req); err != nil {
		t.Fatal(err)
	}
	// The tool hook receives a name, never the tool input or output; the sentinel goes in as the
	// second argument to show that the path keeps nothing of it.
	s.engine.budgetOnToolCall(agent.RunInfo{TaskID: taskNum, IntentID: 5}, budgetSentinel)

	body := getBudget(s, token, task.ID).Body.String()
	if got := decodeBudget(t, getBudget(s, token, task.ID)); got.Task.LLMCalls != 1 {
		t.Fatalf("task llm_calls = %d, want 1 (the hooked call was metered)", got.Task.LLMCalls)
	}
	if strings.Contains(body, budgetSentinel) {
		t.Fatalf("budget answer holds the sentinel: %s", body)
	}
	if out := readLog(); strings.Contains(out, budgetSentinel) {
		t.Fatalf("budget log output holds the sentinel:\n%s", out)
	}
}

func TestBudgetCountsWebFetchNotWebSearch(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	taskNum, _ := strconv.ParseInt(task.ID, 10, 64)
	s, token := budgetAPIServer(t, f)

	s.engine.budgetOnToolCall(agent.RunInfo{TaskID: taskNum, IntentID: 5}, "WebFetch")
	got := decodeBudget(t, getBudget(s, token, task.ID))
	if got.Task.ToolCalls != 1 {
		t.Fatalf("task tool_calls = %d, want 1 for one WebFetch call", got.Task.ToolCalls)
	}
	named := false
	for _, n := range got.ToolCallsExcluded {
		named = named || n == "web_search"
	}
	if !named {
		t.Fatalf("tool_calls_excluded = %v, want web_search named", got.ToolCallsExcluded)
	}
}

func TestBudgetAnswerCarriesRowsRejected(t *testing.T) {
	snap := BudgetSnapshot{Mode: budgetModeObserve, Ledger: budget.Snapshot{RowsRejected: 3}}
	raw, err := json.Marshal(budgetAnswer(snap, 0, 0, time.Unix(1_700_000_000, 0)))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"rows_rejected":3`) {
		t.Fatalf("answer has no rows_rejected: %s", raw)
	}
}

func TestBudgetAPICancelledRequestStopsTheSeed(t *testing.T) {
	f := newBudgetPGFixture(t)
	task := f.newTask()
	s, token := budgetAPIServer(t, f)
	s.engine.budgetEvict(task.ID) // no ledger: the answer is a one-shot snapshot
	t.Cleanup(func() { s.engine.budget.loadSeed = nil })
	started, seedEnded := make(chan struct{}), make(chan error, 1)
	s.engine.budget.loadSeed = func(ctx context.Context, _ string, _ func() []db.UsageKey) (db.BudgetSeed, error) {
		close(started)
		<-ctx.Done()
		seedEnded <- ctx.Err()
		return db.BudgetSeed{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID+"/budget", nil).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.Handler().ServeHTTP(rec, req)
	}()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the handler kept waiting after its request was cancelled")
	}
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	select {
	case err := <-seedEnded: // the seed timeout is 2 s: only the cancellation gives Canceled
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the seed ended with %v, want it cancelled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the seed kept running after its request was cancelled")
	}
}

// A server started by a test must leave no task loop behind: one that kept planning would take a
// tool-process lease of whichever test runs next.
func TestBudgetAPIServerLeavesNoTaskLoopBehind(t *testing.T) {
	var e *Engine
	t.Run("server", func(t *testing.T) {
		f := newBudgetPGFixture(t)
		f.newTask()
		s, _ := budgetAPIServer(t, f)
		e = s.engine
		e.runtimeMu.Lock()
		n := len(e.runtimes)
		e.runtimeMu.Unlock()
		if n == 0 {
			t.Fatal("the server did not restore the fixture task's runtime: nothing to check")
		}
	})
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	for id, rt := range e.runtimes {
		if rt.ctx.Err() == nil {
			t.Errorf("task %s: its loops still run after the test that started the server ended", id)
		}
	}
}
