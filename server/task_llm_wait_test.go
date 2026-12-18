package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// pinnedTestErr stands in for a claude-oauth failure that is not about quota
// (a local bridge fault): llmpool.Pinned recognises it.
type pinnedTestErr struct{ error }

func (pinnedTestErr) PinnedToProfile() bool { return true }
func (e pinnedTestErr) Unwrap() error       { return e.error }

// heldProvider refuses every call with a subscription hold; safe to count
// from the test while an engine goroutine calls it.
type heldProvider struct {
	calls atomic.Int32
	until time.Time
}

func (p *heldProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls.Add(1)
		yield(llm.StreamEvent{}, claudeHold(p.until))
	}
}

func (p *heldProvider) Complete(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls.Add(1)
	return llm.Message{}, "", llm.Usage{}, claudeHold(p.until)
}

var waitLogin = agent.ClaudeCredentialKey("sk-ant-oat01-WAIT-TESTONLY")

func claudeHold(until time.Time) *agent.ClaudeQuotaError {
	return &agent.ClaudeQuotaError{Reason: agent.ClaudeQuotaExhausted, LimitType: "five_hour", ResetsAt: until.Add(-time.Minute), Until: until, Credential: waitLogin}
}

// A held Claude subscription parks the task through hooks.wait and comes back
// as a quota-blocked error. The chain is never advanced, neither by the quota
// path nor by the consecutive-failure escalation, and nothing is retried.
func TestTaskLLMClaudeQuotaParksInsteadOfAdvancing(t *testing.T) {
	t.Parallel()
	for _, stream := range []bool{true, false} {
		provider := &scriptedLLMProvider{err: claudeHold(time.Now().Add(time.Hour))}
		exhausts, waits := 0, 0
		hooks := taskLLMStreamHooks{
			current: func(ctx context.Context) (taskLLMSelection, error) {
				return taskLLMSelection{profileID: 11, provider: provider}, nil
			},
			exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
				exhausts++
				return db.TaskLLMTransition{PreviousProfileID: 11, Advanced: true, NextProfileID: new(int64)}, nil
			},
			wait: func(_ taskLLMSelection, q *agent.ClaudeQuotaError) {
				if q.LimitType != "five_hour" {
					t.Errorf("wait got %+v", q)
				}
				waits++
			},
		}
		for range llmFailStreakThreshold + 1 {
			var err error
			if stream {
				_, err = collectTaskLLMStream(streamTaskLLM(context.Background(), "wait-7", llm.CompletionRequest{}, hooks))
			} else {
				_, _, _, err = completeTaskLLM(context.Background(), "wait-7", llm.CompletionRequest{}, hooks)
			}
			if !isTaskLLMQuotaBlocked(err) || isTaskLLMChainExhausted(err) || !isTaskLLMRuntimeError(err) {
				t.Fatalf("stream=%v: err %v", stream, err)
			}
			if _, held := agent.ClaudeQuotaFrom(err); !held {
				t.Fatalf("the quota error must stay reachable: %v", err)
			}
		}
		if exhausts != 0 || waits != llmFailStreakThreshold+1 || provider.calls != llmFailStreakThreshold+1 {
			t.Fatalf("stream=%v: exhausts=%d waits=%d calls=%d", stream, exhausts, waits, provider.calls)
		}
	}
}

// Any other failure pinned to a claude-oauth profile passes through untouched:
// no consecutive-failure escalation to the next chain profile.
func TestTaskLLMPinnedFailureNeverEscalates(t *testing.T) {
	t.Parallel()
	pinned := pinnedTestErr{errors.New("claude-oauth: desync: the CLI fell out of step")}
	provider := &scriptedLLMProvider{err: pinned}
	exhausts := 0
	hooks := taskLLMStreamHooks{
		current: func(ctx context.Context) (taskLLMSelection, error) {
			// Same-provider retries off: this test counts calls, not backoff.
			return taskLLMSelection{profileID: 11, provider: provider, retry: agent.RetryConfig{StreamAttempts: -1}}, nil
		},
		exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
			exhausts++
			return db.TaskLLMTransition{}, nil
		},
	}
	for range llmFailStreakThreshold * 2 {
		_, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "pinned-7", llm.CompletionRequest{}, hooks))
		if !errors.Is(err, pinned.error) || isTaskLLMRuntimeError(err) {
			t.Fatalf("err %v", err)
		}
	}
	if exhausts != 0 {
		t.Fatalf("a pinned failure escalated the chain %d times", exhausts)
	}
}

// refusingProvider fails its first call with err after the given events, then
// answers: the claude-oauth bridge after a refusal it could not retry in place,
// whose next call for the same session runs on the refusal fallback model.
type refusingProvider struct {
	before []llm.StreamEvent
	err    error
	calls  atomic.Int32
}

func (p *refusingProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		first := p.calls.Add(1) == 1
		events := []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "on claude-opus-5"}, {Type: llm.SEMessageDelta, StopReason: "end_turn"}, {Type: llm.SEMessageStop}}
		if first {
			events = p.before
		}
		for _, ev := range events {
			if !yield(ev, nil) {
				return
			}
		}
		if first {
			yield(llm.StreamEvent{}, p.err)
		}
	}
}

func (p *refusingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// A claude-oauth refusal the bridge returns (design doc 7.1) is pinned and has
// no HTTP status, in the wording agent.bridgeRefusalError produces. The task
// router retries it on the same provider while nothing is committed (only the
// refused reply's message_start went out), which is how the call reaches the
// fallback model; once output is committed it passes it through untouched, as
// an error the worker's model_error rerun retries. The chain never moves.
func TestTaskLLMRetriesClaudeRefusal(t *testing.T) {
	t.Parallel()
	refusal := pinnedTestErr{errors.New("claude-oauth: refusal: the model's safeguards stopped this turn (stop_reason refusal, category cyber) (the conversation continues on claude-opus-5)")}
	if !isRetryableStreamError(refusal) || isQuotaExhaustedError(refusal) {
		t.Fatal("a refusal must read as a transient, non-quota failure")
	}
	for _, c := range []struct {
		name   string
		before []llm.StreamEvent
		calls  int32
	}{
		{"uncommitted", []llm.StreamEvent{{Type: llm.SEMessageStart}}, 2},
		{"committed", []llm.StreamEvent{{Type: llm.SEMessageStart}, {Type: llm.SETextDelta, Text: "Sure, the first step is"}}, 1},
	} {
		provider := &refusingProvider{before: c.before, err: refusal}
		exhausts := 0
		hooks := taskLLMStreamHooks{
			current: func(ctx context.Context) (taskLLMSelection, error) {
				return taskLLMSelection{profileID: 11, provider: provider, retry: agent.RetryConfig{StreamInterval: time.Millisecond}}, nil
			},
			exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
				exhausts++
				return db.TaskLLMTransition{}, nil
			},
		}
		events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "refusal-7", llm.CompletionRequest{}, hooks))
		if n := provider.calls.Load(); n != c.calls || exhausts != 0 {
			t.Fatalf("%s: %d calls, %d exhausts", c.name, n, exhausts)
		}
		if c.name == "uncommitted" {
			text := ""
			for _, ev := range events {
				text += ev.Text
			}
			if err != nil || text != "on claude-opus-5" {
				t.Fatalf("%s: %q %v", c.name, text, err)
			}
			continue
		}
		if !errors.Is(err, refusal.error) || isTaskLLMRuntimeError(err) || !retryableWorkerModelError(harness.ReasonModelError, err) {
			t.Fatalf("%s: the worker must rerun on it: %v", c.name, err)
		}
	}
}

func TestResolvedTaskStatusKeepsWaitingStartedTaskRunning(t *testing.T) {
	t.Parallel()
	engine := NewEngine(nil)
	engine.started.Store("8", true)
	task := &Task{ID: "8", Status: "running"}
	task.setLLMWait(time.Now().Add(time.Hour), "held", waitLogin)
	s := &Server{engine: engine}
	if got := s.resolvedTaskStatus(task); got != "running" {
		t.Fatalf("waiting started status=%q, want running", got)
	}
}

// The whole wait against Postgres: a refused call parks the task (persisted,
// announced once, planner/workers idle), a restart restores it, and the reset
// reopens the quota-blocked intent, wakes the task and credits the waited time
// onto the timeout budget. Saving the task's LLM settings resumes it early.
func TestClaudeSubscriptionWaitParksAndResumesTask(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	t.Cleanup(func() { agent.ReleaseClaudeSubscription(waitLogin); agent.ReleaseClaudeSubscription("") }) // restoreTaskLLMWaits holds the process-wide bridge
	s.cfgMu.Lock()
	s.llmOn, s.llmProv = true, &scriptedLLMProvider{}
	s.cfgMu.Unlock()
	task, err := m.CreateTaskWithOptions("subscription wait", "resume after the reset", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	// Paused, so ending the wait reopens intents but never admits the task:
	// no engine loop claims the intent while the test inspects it. (A paused
	// task stays paused across a wait; admission is endTaskLLMWait's job only
	// for tasks that are not.)
	if err := m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	taskID, _ := parseTaskID(task.ID)
	intentID, err := task.Store.AddIntent(map[string]any{"action": "stopped by the limit"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if !s.engine.ReadyFor(task) {
		t.Fatal("task should be runnable before the wait")
	}

	until := time.Now().Add(time.Hour).Truncate(time.Second)
	s.recordTaskLLMWait(task.ID, task, 0, claudeHold(until))
	s.recordTaskLLMWait(task.ID, task, 0, claudeHold(until)) // a second worker finding out
	// The worker's run settles its intent like this (engine terminal routing).
	if err := task.Store.SetIntentBlockedReason(intentID, db.IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	if !task.llmWaiting() || s.engine.ReadyFor(task) {
		t.Fatal("a waiting task must not run planner or workers")
	}
	if dto := taskDTO(task, s.resolvedTaskStatus(task)); dto.LLMWaitUntil != until.UTC().Format(time.RFC3339) || !strings.Contains(dto.LLMWaitReason, "five_hour") {
		t.Fatalf("dto wait %q %q", dto.LLMWaitUntil, dto.LLMWaitReason)
	}
	if n := waitActivities(t, task, "waiting", 1); n != 1 {
		t.Fatalf("the wait must be announced once, got %d", n)
	}
	// A refused bootstrap: no goals yet, so a restart must not start its loops.
	if !s.deferredBootstrap(task) {
		t.Fatal("a waiting task without goals is a deferred bootstrap")
	}

	// Restart: the wait comes back from the database.
	task.setLLMWait(time.Time{}, "", "")
	agent.ReleaseClaudeSubscription(waitLogin)
	s.restoreTaskLLMWaits()
	if got, _ := task.llmWait(); !got.Equal(until) || task.llmWaitCredential() != waitLogin {
		t.Fatalf("restored wait %v on %q, want %v on %q", got, task.llmWaitCredential(), until, waitLogin)
	}
	if h := agent.ClaudeSubscriptionHold(waitLogin); h == nil || !h.Until.Equal(until) || agent.ClaudeSubscriptionHold("") != nil {
		t.Fatalf("restore must hold the waited-on login only: %v / %v", h, agent.ClaudeSubscriptionHold(""))
	}

	// The reset passes: give the task a deadline and an older wait start so the
	// credit is visible.
	if _, err := m.pg.Exec(`UPDATE tasks SET deadline_at=now()+interval '1 hour' WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE task_llm_waits SET created_at=now()-interval '2 hours' WHERE task_id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	s.resumeDueLLMWaits(time.Now()) // not due yet
	if !task.llmWaiting() {
		t.Fatal("resumed before the reset")
	}
	s.resumeDueLLMWaits(until.Add(time.Second))
	if task.llmWaiting() || !s.engine.ReadyFor(task) {
		t.Fatal("the wait did not end at the reset")
	}
	if s.engine.Started(task.ID) || !task.lifecycleSnapshot().Paused {
		t.Fatal("ending the wait must not start or unpause a paused task")
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "open" || node.BlockedReason != "" {
		t.Fatalf("quota-blocked intent not reopened: %+v %v", node, err)
	}
	var credited float64
	if err := m.pg.QueryRow(`SELECT EXTRACT(EPOCH FROM deadline_at - now()) FROM tasks WHERE id=$1`, taskID).Scan(&credited); err != nil {
		t.Fatal(err)
	}
	if credited < 2.9*3600 || credited > 3.1*3600 {
		t.Fatalf("deadline not credited with the waited time: %.0fs left", credited)
	}
	if rows, _ := m.pg.TaskLLMWaits(); containsWait(rows, taskID) {
		t.Fatal("wait row left behind")
	}
	if n := waitActivities(t, task, "resumed", 1); n != 1 {
		t.Fatalf("resume not announced: %d", n)
	}

	// Manual resume before the reset: saving the task's LLM settings.
	saveLLM := func(id string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"llm_profile_ids": []int64{}})
		req := httptest.NewRequest(http.MethodPut, "/api/tasks/"+id+"/llm", bytes.NewReader(body))
		req.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		s.updateTaskLLMProfiles(rec, req)
		return rec
	}
	s.recordTaskLLMWait(task.ID, task, 0, claudeHold(time.Now().Add(5*time.Hour)))
	if err := task.Store.SetIntentBlockedReason(intentID, db.IntentBlockedLLMQuota); err != nil {
		t.Fatal(err)
	}
	agent.HoldClaudeSubscription(waitLogin, time.Now().Add(5*time.Hour), "five_hour")
	agent.HoldClaudeSubscription("", time.Now().Add(5*time.Hour), "five_hour")
	// Saving another task that is not waiting leaves the login held.
	other, err := m.CreateTaskWithOptions("not waiting", "unrelated", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(other.ID, DeleteTaskOptions{}) })
	if rec := saveLLM(other.ID); rec.Code != http.StatusOK || agent.ClaudeSubscriptionHold(waitLogin) == nil {
		t.Fatalf("saving a task that is not waiting lifted the hold: %d", rec.Code)
	}
	if rec := saveLLM(task.ID); rec.Code != http.StatusOK || task.llmWaiting() || agent.ClaudeSubscriptionHold(waitLogin) != nil {
		t.Fatalf("manual resume: %d %s waiting=%v hold=%v", rec.Code, rec.Body.String(), task.llmWaiting(), agent.ClaudeSubscriptionHold(waitLogin))
	}
	if agent.ClaudeSubscriptionHold("") == nil {
		t.Fatal("resuming a task released a login it was not waiting on")
	}
	if node, _ := task.Store.GetNode(intentID); node == nil || node.State != "open" {
		t.Fatalf("manual resume did not reopen the intent: %+v", node)
	}
}

// A goal decomposition refused by a held subscription defers the task instead
// of failing it; the end of the wait runs the decomposition again.
func TestClaudeSubscriptionWaitDefersGoalDecomposition(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	provider := &heldProvider{until: time.Now().Add(time.Hour)}
	s.cfgMu.Lock()
	s.llmOn, s.llmProv = true, provider
	s.cfgMu.Unlock()
	task, err := m.CreateTaskWithOptions("deferred decomposition", "find the admin panel", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	s.startTaskEngine(task)
	if got := m.TaskStatus(task.ID); got == "failed" {
		t.Fatal("a held subscription failed the task")
	}
	if !task.llmWaiting() || !s.deferredBootstrap(task) || s.engine.Started(task.ID) {
		t.Fatalf("waiting=%v deferred=%v started=%v", task.llmWaiting(), s.deferredBootstrap(task), s.engine.Started(task.ID))
	}
	calls := provider.calls.Load()
	if !s.endTaskLLMWait(task, "test reset", false) {
		t.Fatal("the wait did not end")
	}
	deadline := time.Now().Add(5 * time.Second)
	for provider.calls.Load() == calls && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if provider.calls.Load() == calls {
		t.Fatal("ending the wait did not run the goal decomposition again")
	}
	for !task.llmWaiting() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := m.TaskStatus(task.ID); got == "failed" || !task.llmWaiting() {
		t.Fatalf("still held: status %q waiting %v", got, task.llmWaiting())
	}
}

// A subscription profile ends every failover chain: as the head it gets no
// pool at all, and after a paid head nothing follows it.
func TestClaudeOAuthProfileEndsFailoverChain(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	if m.pg == nil {
		db.SkipNoPG(t)
	}
	s := New(t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())
	was := m.LLMPoolEnabled()
	if err := m.SetLLMPoolEnabled(true); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.SetLLMPoolEnabled(was) })
	mk := func(name, format string, priority int, key string) int64 {
		id, err := m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("%s-%d", name, time.Now().UnixNano()), Format: format, Model: "test-model", APIKey: key, Priority: priority, Streaming: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(id) })
		return id
	}
	paidHead := mk("t-pool-paid-head", "anthropic", 900002, "synthetic-key")
	sub := mk("t-pool-subscription", "claude-oauth", 900001, "")
	paidTail := mk("t-pool-paid-tail", "anthropic", 900000, "synthetic-key")

	pool := s.poolChain(paidHead, &scriptedLLMProvider{}, agent.Config{Format: llm.FormatAnthropic})
	if pool == nil {
		t.Fatal("a paid head with fallbacks should get a pool")
	}
	members := pool.Members()
	if last := members[len(members)-1]; last.ID != sub {
		t.Fatalf("the chain must end at the subscription profile, last is #%d", last.ID)
	}
	for _, mem := range members {
		if mem.ID == paidTail {
			t.Fatal("a paid profile follows the subscription profile")
		}
	}
	if s.poolChain(sub, &scriptedLLMProvider{}, agent.Config{Format: agent.FormatClaudeOAuth}) != nil {
		t.Fatal("a subscription head must not get a failover pool")
	}
}

func containsWait(rows []db.TaskLLMWait, taskID int64) bool {
	for _, w := range rows {
		if w.TaskID == taskID {
			return true
		}
	}
	return false
}

// waitActivities counts the task's activities carrying an llm_transition of the
// given mode, polling briefly since activities may be written asynchronously.
func waitActivities(t *testing.T, task *Task, mode string, want int) int {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		acts, _, err := task.Store.ActivityList(nil, 0, 500)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, a := range acts {
			var meta llmActivityMetadata
			if len(a.Metadata) > 0 && json.Unmarshal(a.Metadata, &meta) == nil && meta.LLMTransition.Mode == mode {
				n++
			}
		}
		if n >= want || time.Now().After(deadline) {
			return n
		}
		time.Sleep(50 * time.Millisecond)
	}
}
