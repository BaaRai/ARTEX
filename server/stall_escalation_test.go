package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

type stallCall struct {
	Stream    bool `json:"stream"`
	MaxTokens int  `json:"max_tokens"`
}

// stallModel is a model endpoint that answers "done", or what fail says.
type stallModel struct {
	id    int64
	name  string
	host  string
	mu    sync.Mutex
	calls []stallCall
	fail  func(w http.ResponseWriter, r *http.Request) bool
}

func (m *stallModel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var call stallCall
	_ = json.NewDecoder(r.Body).Decode(&call)
	m.mu.Lock()
	m.calls = append(m.calls, call)
	fail := m.fail
	m.mu.Unlock()
	if fail != nil && fail(w, r) {
		return
	}
	if call.Stream {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"done"}}]}`+"\n\n"+
			`data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":3}}`+"\n\ndata: [DONE]\n\n")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":3}}`)
}

func (m *stallModel) failWith(fn func(w http.ResponseWriter, r *http.Request) bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.fail = fn
}

// take returns the calls since the last take.
func (m *stallModel) take() []stallCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	calls := m.calls
	m.calls = nil
	return calls
}

func stallHTTPError(status int, body string) func(http.ResponseWriter, *http.Request) bool {
	return func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
		return true
	}
}

var stallQuotaError = stallHTTPError(429, `{"error":{"message":"You exceeded your current quota","type":"insufficient_quota","code":"insufficient_quota"}}`)

type stallLab struct {
	s           *Server
	task        *Task
	normal, esc *stallModel
}

// newStallLab builds a server with two model profiles. The task's chain holds the normal
// one unless edit changes the options.
func newStallLab(t *testing.T, edit func(l *stallLab, opts *db.TaskCreateOptions)) *stallLab {
	t.Helper()
	skipWithoutDSN(t)
	resetLLMFailStreaksForTest()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	l := &stallLab{normal: &stallModel{}, esc: &stallModel{}}
	for i, model := range []*stallModel{l.normal, l.esc} {
		endpoint := httptest.NewServer(model)
		t.Cleanup(endpoint.Close)
		model.host = endpoint.Listener.Addr().String()
		model.name = fmt.Sprintf("stall-%d-%d", i, time.Now().UnixNano())
		p := &db.LLMProfile{Name: model.name, Format: "openai", BaseURL: endpoint.URL + "/v1", Model: "m", APIKey: "test-key",
			Streaming: i == 0, MaxTokens: []int{4096, 64000}[i],
			Retry: db.RetryOverride{Connect: db.RetryRule{Attempts: -1}, Stream: db.RetryRule{Attempts: 1, IntervalMS: 1}}}
		if model.id, err = m.pg.SaveProfile(p); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = m.pg.DeleteProfile(model.id) })
	}
	ctx, cancel := context.WithCancel(context.Background())
	l.s = New(ctx, m, "", m.dir, m.dir)
	l.s.allowLoopbackModels = true // the fake models listen on loopback (test-only guard seam)
	t.Cleanup(func() { stopTestServer(t, l.s, cancel) })
	opts := db.TaskCreateOptions{LLMProfileIDs: []int64{l.normal.id}, Launch: db.TaskLaunchOptions{EscalationLLMProfileID: &l.esc.id}}
	if edit != nil {
		edit(l, &opts)
	}
	if l.task, err = m.CreateTaskWithOptions("stall escalation", "Audit example.test", opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM llm_usage WHERE task_id=$1`, l.task.ID)
		_, _ = m.DeleteTask(l.task.ID, DeleteTaskOptions{})
	})
	return l
}

func (l *stallLab) intent(t *testing.T) *db.Node {
	t.Helper()
	id, err := l.task.Store.AddIntent(map[string]any{"summary": "look"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	n, err := l.task.Store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// ended adds n intents that finished in state without a result.
func (l *stallLab) ended(t *testing.T, state string, n int) (last int64) {
	t.Helper()
	for range n {
		last = l.intent(t).ID
		if err := l.task.Store.SetIntentState(last, state); err != nil {
			t.Fatal(err)
		}
	}
	return last
}

func (l *stallLab) verifiedFact(t *testing.T, intentID int64) {
	t.Helper()
	id, err := l.task.Store.AddNode(db.KindFact, map[string]any{"summary": "f", "outcome": "verified"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.task.Store.Link(intentID, db.RelYields, id); err != nil {
		t.Fatal(err)
	}
}

// run executes a new intent through the engine and returns how often each model was called.
func (l *stallLab) run(t *testing.T) (normal, esc int) {
	t.Helper()
	l.runIntent(t, l.intent(t).ID)
	return len(l.normal.take()), len(l.esc.take())
}

func (l *stallLab) runIntent(t *testing.T, id int64) {
	t.Helper()
	token, err := l.task.Store.ClaimIntentToken(id, "work#1")
	if err != nil || token == "" {
		t.Fatalf("claim: %q, %v", token, err)
	}
	intent, err := l.task.Store.GetNode(id)
	if err != nil {
		t.Fatal(err)
	}
	l.s.engine.runIntent(context.Background(), l.task, "work#1", l.s.agentsForTask(l.task).wk, intent, token, time.Now(), "", "")
}

func (l *stallLab) want(t *testing.T, step string, wantNormal, wantEsc int) {
	t.Helper()
	if normal, esc := l.run(t); normal != wantNormal || esc != wantEsc {
		t.Fatalf("%s: normal model called %d times, escalation model %d; want %d and %d", step, normal, esc, wantNormal, wantEsc)
	}
}

type stallTrace struct {
	previous, next int64
	reason         string
}

// traces returns the stall escalation activities of the task, and checks their shape.
func (l *stallLab) traces(t *testing.T) []stallTrace {
	t.Helper()
	acts, _, err := l.task.Store.ActivityList(nil, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var out []stallTrace
	for _, a := range acts {
		var meta llmActivityMetadata
		_ = json.Unmarshal(a.Metadata, &meta)
		tr := meta.LLMTransition
		if tr.Mode != "stall_escalation" {
			continue
		}
		if a.Kind != "llm_switch" || a.Worker != "system" || a.NodeID == nil || tr.Previous == nil || a.Summary == "" {
			t.Fatalf("trace = %+v", a)
		}
		got := stallTrace{previous: tr.Previous.ID, reason: tr.Reason}
		if tr.Next != nil {
			got.next = tr.Next.ID
		}
		out = append(out, got)
	}
	return out
}

func (l *stallLab) wantTraces(t *testing.T, want ...[2]int64) []stallTrace {
	t.Helper()
	got := l.traces(t)
	if len(got) != len(want) {
		t.Fatalf("traces = %+v, want %v", got, want)
	}
	for i, w := range want {
		if got[i].previous != w[0] || got[i].next != w[1] || got[i].reason == "" {
			t.Fatalf("trace %d = %+v, want %d to %d", i, got[i], w[0], w[1])
		}
	}
	return got
}

// The runs of this test bring no result, so each one is itself a dead end.
func TestStallEscalationAfterDeadEnds(t *testing.T) {
	t.Setenv(EscalationAfterStallsEnv, "")
	l := newStallLab(t, nil)
	l.want(t, "no dead end", 1, 0)
	l.want(t, "one dead end", 1, 0)
	if got := l.traces(t); len(got) != 0 {
		t.Fatalf("traces below the threshold: %+v", got)
	}
	l.want(t, "two dead ends", 0, 1)
	got := l.wantTraces(t, [2]int64{l.normal.id, l.esc.id})
	if !strings.Contains(got[0].reason, "2 ") || !strings.Contains(got[0].reason, "threshold 2") {
		t.Fatalf("reason %q does not give the count and the threshold", got[0].reason)
	}
	l.want(t, "three dead ends", 0, 1)

	l.verifiedFact(t, l.ended(t, "done", 1))
	l.want(t, "after a verified fact", 1, 0)
	l.want(t, "one dead end after the fact", 1, 0)
	l.want(t, "two dead ends after the fact", 0, 1)
}

func TestStallEscalationThreshold(t *testing.T) {
	for raw, want := range map[string]int{"": 2, "1": 1, " 20 ": 20, "0": 2, "21": 2, "-1": 2, "many": 2} {
		t.Setenv(EscalationAfterStallsEnv, raw)
		if got := escalationAfterStalls(); got != want {
			t.Errorf("%q: threshold %d, want %d", raw, got, want)
		}
	}
	t.Setenv(EscalationAfterStallsEnv, "1")
	l := newStallLab(t, nil)
	l.want(t, "no dead end", 1, 0)
	l.want(t, "one dead end", 0, 1)
}

func TestStallEscalationSetting(t *testing.T) {
	zero := int64(0)
	for _, tc := range []struct {
		name  string
		env   func(l *stallLab) string
		field func(l *stallLab) *int64
		want  bool
	}{
		{"variable by id", func(l *stallLab) string { return strconv.FormatInt(l.esc.id, 10) }, nil, true},
		{"variable by name", func(l *stallLab) string { return " " + l.esc.name + " " }, nil, true},
		{"field over variable", func(l *stallLab) string { return "no such profile" }, func(l *stallLab) *int64 { return &l.esc.id }, true},
		{"field 0 beats the variable", func(l *stallLab) string { return l.esc.name }, func(*stallLab) *int64 { return &zero }, false},
		{"variable 0", func(*stallLab) string { return "0" }, nil, false},
		{"nothing set", func(*stallLab) string { return "" }, nil, false},
		{"the profile the run uses anyway", func(l *stallLab) string { return l.normal.name }, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStallLab(t, func(l *stallLab, opts *db.TaskCreateOptions) {
				t.Setenv(EscalationLLMProfileEnv, tc.env(l))
				opts.Launch.EscalationLLMProfileID = nil
				if tc.field != nil {
					opts.Launch.EscalationLLMProfileID = tc.field(l)
				}
			})
			l.ended(t, "exhausted", 3)
			ctx := context.Background()
			if got := l.s.withStallEscalation(ctx, l.task, l.intent(t)); (got != ctx) != tc.want {
				t.Fatalf("escalated = %v, want %v", got != ctx, tc.want)
			}
			if got := len(l.traces(t)); (got == 1) != tc.want || got > 1 {
				t.Fatalf("%d traces", got)
			}
		})
	}
}

// A task of an old release has no origin node. It follows the variable.
func TestStallEscalationTaskWithoutOrigin(t *testing.T) {
	l := newStallLab(t, nil)
	t.Setenv(EscalationLLMProfileEnv, l.esc.name)
	if _, err := l.s.m.pg.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1 AND state=$2`, l.task.Store.ID(), db.StateOrigin); err != nil {
		t.Fatal(err)
	}
	if _, err := l.task.Store.LaunchOptions(context.Background()); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("launch options without the origin node: %v", err)
	}
	l.escalated(t)
}

// An id wins over a profile whose name is made of the same digits.
func TestStallEscalationNumericName(t *testing.T) {
	l := newStallLab(t, nil)
	id, err := l.s.m.pg.SaveProfile(&db.LLMProfile{Name: strconv.FormatInt(l.esc.id, 10), Format: "openai", Model: "m", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.s.m.pg.DeleteProfile(id) })
	if got, err := l.s.escalationProfileID(strconv.FormatInt(l.esc.id, 10), true); err != nil || got != l.esc.id {
		t.Fatalf("resolved %d, %v; want the id %d", got, err, l.esc.id)
	}
}

// Whatever keeps the escalation profile from starting, the run uses its normal profile
// and the operator sees one trace for it.
func TestStallEscalationCannotStart(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T, l *stallLab)
		prev  func(l *stallLab) int64
	}{
		{"variable names no profile", func(t *testing.T, l *stallLab) { t.Setenv(EscalationLLMProfileEnv, "no such profile") }, nil},
		{"deleted profile", func(t *testing.T, l *stallLab) {
			if err := l.s.m.pg.DeleteProfile(l.esc.id); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"profile without a key", func(t *testing.T, l *stallLab) {
			if _, err := l.s.m.pg.Exec(`UPDATE llm_profiles SET api_key='' WHERE id=$1`, l.esc.id); err != nil {
				t.Fatal(err)
			}
		}, func(l *stallLab) int64 { return l.esc.id }},
		{"open breaker", func(_ *testing.T, l *stallLab) { l.s.llmHealth.Trip(l.esc.id, "down", true) }, func(l *stallLab) int64 { return l.esc.id }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) {
				if tc.name == "variable names no profile" {
					opts.Launch.EscalationLLMProfileID = nil
				}
			})
			tc.setup(t, l)
			l.ended(t, "exhausted", 2)
			id := l.intent(t).ID
			l.runIntent(t, id)
			if normal, esc := len(l.normal.take()), len(l.esc.take()); normal != 1 || esc != 0 {
				t.Fatalf("normal model called %d times, escalation model %d; want 1 and 0", normal, esc)
			}
			acts, _, err := l.task.Store.ActivityList(&id, 0, 1000)
			if err != nil {
				t.Fatal(err)
			}
			traces := 0
			for _, a := range acts {
				var meta llmActivityMetadata
				_ = json.Unmarshal(a.Metadata, &meta)
				if meta.LLMTransition.Mode != "stall_escalation" {
					continue
				}
				traces++
				if next := meta.LLMTransition.Next; next == nil || next.ID != l.normal.id || meta.LLMTransition.Reason == "" {
					t.Fatalf("trace = %+v", meta.LLMTransition)
				}
				if tc.prev != nil && (meta.LLMTransition.Previous == nil || meta.LLMTransition.Previous.ID != tc.prev(l)) {
					t.Fatalf("trace = %+v", meta.LLMTransition)
				}
			}
			if traces != 1 {
				t.Fatalf("%d traces, want 1", traces)
			}
		})
	}
}

// A failing escalation profile costs the run nothing: the same request is answered by
// the normal profile, and the task's chain does not move.
func TestStallEscalationFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name     string
		fail     func(http.ResponseWriter, *http.Request) bool
		escCalls int
	}{
		{"quota", stallQuotaError, 1},
		{"repeated server error", stallHTTPError(500, `{"error":{"message":"boom"}}`), 2}, // one retry on the same provider
		{"refused key", stallHTTPError(401, `{"error":{"message":"bad key"}}`), 1},
		{"request too long", stallHTTPError(400, `{"error":{"message":"This model's maximum context length is 1000 tokens"}}`), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStallLab(t, nil)
			l.esc.failWith(tc.fail)
			l.ended(t, "exhausted", 2)
			num, _ := parseTaskID(l.task.ID)
			before, err := l.s.m.pg.GetTask(num)
			if err != nil {
				t.Fatal(err)
			}
			id := l.intent(t).ID
			l.runIntent(t, id)
			normal, esc := l.normal.take(), l.esc.take()
			if len(normal) != 1 || len(esc) != tc.escCalls {
				t.Fatalf("normal model called %d times, escalation model %d; want 1 and %d", len(normal), len(esc), tc.escCalls)
			}
			// The session was built for both models; only the escalated call has the cap
			// of the escalation profile.
			if want := (stallCall{Stream: false, MaxTokens: 64000}); esc[0] != want {
				t.Errorf("escalated call = %+v, want %+v", esc[0], want)
			}
			if want := (stallCall{Stream: false, MaxTokens: 4096}); normal[0] != want {
				t.Errorf("replayed call = %+v, want %+v", normal[0], want)
			}
			if n, err := l.task.Store.GetNode(id); err != nil || n.State != "exhausted" {
				t.Errorf("intent = %+v, %v; want exhausted, the state of a run without result", n, err)
			}
			l.wantTraces(t, [2]int64{l.normal.id, l.esc.id}, [2]int64{l.esc.id, l.normal.id})
			after, err := l.s.m.pg.GetTask(num)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(before.ActiveLLMProfileID, after.ActiveLLMProfileID) || before.LLMChainRevision != after.LLMChainRevision ||
				before.LLMFailoverState != after.LLMFailoverState || !reflect.DeepEqual(before.ReadyLLMProfileIDs, after.ReadyLLMProfileIDs) {
				t.Errorf("the chain moved: %+v, then %+v", before, after)
			}
		})
	}
}

// The first session of an escalated run fits both profiles. A rerun after the fallback is
// built for the normal profile alone, which streams.
func TestStallEscalationRerunAfterFallback(t *testing.T) {
	l := newStallLab(t, nil)
	if err := l.s.m.pg.SetLLMRetryPolicy(db.LLMRetryPolicy{Intent: db.RetryRule{IntervalMS: 1}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.s.m.pg.SetLLMRetryPolicy(db.LLMRetryPolicy{}) })
	l.esc.failWith(stallQuotaError)
	var failures atomic.Int64
	failures.Store(2) // the call and its retry on the same provider
	l.normal.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		if failures.Add(-1) < 0 {
			return false
		}
		return stallHTTPError(500, `{"error":{"message":"boom"}}`)(w, r)
	})
	l.ended(t, "exhausted", 2)
	l.runIntent(t, l.intent(t).ID)
	first, last := stallCall{MaxTokens: 4096}, stallCall{Stream: true, MaxTokens: 4096}
	if calls := l.normal.take(); !reflect.DeepEqual(calls, []stallCall{first, first, last}) {
		t.Fatalf("calls of the normal model = %+v", calls)
	}
	if n := len(l.esc.take()); n != 1 {
		t.Fatalf("the escalation model was called %d times, want 1", n)
	}
	l.wantTraces(t, [2]int64{l.normal.id, l.esc.id}, [2]int64{l.esc.id, l.normal.id})
}

// escalated returns the context of a run on the escalation profile.
func (l *stallLab) escalated(t *testing.T) context.Context {
	t.Helper()
	l.ended(t, "exhausted", 2)
	ctx := l.s.withStallEscalation(context.Background(), l.task, l.intent(t))
	if stallEscalationFrom(ctx) == nil {
		t.Fatal("the run is not escalated")
	}
	return ctx
}

func (l *stallLab) worker() *taskLLMRuntime {
	return &taskLLMRuntime{s: l.s, taskID: l.task.ID, agentKey: "worker"}
}

func stallRequest() llm.CompletionRequest {
	return llm.CompletionRequest{Messages: []llm.Message{llm.UserText("go")}, MaxTokens: 4096}
}

func drainStream(r *taskLLMRuntime, ctx context.Context) (text string, err error) {
	for ev, e := range r.Stream(ctx, stallRequest()) {
		if e != nil {
			return text, e
		}
		if ev.Type == llm.SETextDelta {
			text += ev.Text
		}
	}
	return text, nil
}

// On the streaming path a failure before any output is replayed on the normal profile. A
// failure after output surfaces, because a replay would repeat what the caller has. Both
// end the escalation of the run.
func TestStallEscalationStream(t *testing.T) {
	l := newStallLab(t, nil)
	ctx := l.escalated(t)
	if text, err := drainStream(l.worker(), ctx); err != nil || text != "done" {
		t.Fatalf("escalated stream = %q, %v", text, err)
	}
	if esc := l.esc.take(); len(esc) != 1 || esc[0] != (stallCall{Stream: true, MaxTokens: 64000}) || len(l.normal.take()) != 0 {
		t.Fatalf("escalated calls = %+v", esc)
	}

	l.esc.failWith(func(w http.ResponseWriter, _ *http.Request) bool {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, `data: {"choices":[{"index":0,"delta":{"role":"assistant","content":"half"}}]}`+"\n\n")
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	})
	if text, err := drainStream(l.worker(), ctx); err == nil || text != "half" {
		t.Fatalf("broken stream = %q, %v; want the half answer and an error", text, err)
	}
	if n := len(l.normal.take()); n != 0 {
		t.Fatalf("a delivered answer was replayed (%d normal calls)", n)
	}
	l.esc.take()
	if text, err := drainStream(l.worker(), ctx); err != nil || text != "done" || len(l.esc.take()) != 0 || len(l.normal.take()) != 1 {
		t.Fatalf("rerun after the broken stream = %q, %v", text, err)
	}

	ctx = l.escalated(t)
	l.esc.failWith(stallQuotaError)
	if text, err := drainStream(l.worker(), ctx); err != nil || text != "done" {
		t.Fatalf("stream after the fallback = %q, %v", text, err)
	}
	if normal := l.normal.take(); len(normal) != 1 || normal[0] != (stallCall{Stream: true, MaxTokens: 4096}) {
		t.Fatalf("replayed calls = %+v", normal)
	}
	// The rest of the run stays on the normal profile.
	l.esc.take()
	if _, err := drainStream(l.worker(), ctx); err != nil || len(l.esc.take()) != 0 || len(l.normal.take()) != 1 {
		t.Fatalf("the run went back to the escalation profile: %v", err)
	}
	up, down := [2]int64{l.normal.id, l.esc.id}, [2]int64{l.esc.id, l.normal.id}
	l.wantTraces(t, up, down, up, down)
}

// A committed quota error on an escalated stream disables escalation and returns a
// taskLLMError so the engine does not replay the worker run, without touching the task's
// profile chain. An uncommitted quota error still falls back cleanly to the normal profile.
func TestStallEscalationStreamCommittedQuotaNoReplay(t *testing.T) {
	quota := errors.New("openai: status 402: insufficient_quota")

	t.Run("committed quota disables escalation and skips worker replay", func(t *testing.T) {
		esc := &stallEscalation{profileID: 99, normalID: 11}
		ctx := context.WithValue(context.Background(), stallEscalationKey{}, esc)
		escProv := &scriptedLLMProvider{
			events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "partial"}},
			err:    quota,
		}
		normalProv := &scriptedLLMProvider{
			events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "normal"}},
		}
		exhaustCalls := 0
		hooks := taskLLMStreamHooks{
			current: func(ctx context.Context) (taskLLMSelection, error) {
				if e := stallEscalationFrom(ctx); e != nil {
					return taskLLMSelection{
						profileID:       0,
						sourceID:        e.profileID,
						healthProfileID: e.profileID,
						provider:        escProv,
						escalation:      e,
					}, nil
				}
				return taskLLMSelection{
					profileID:       11,
					sourceID:        11,
					healthProfileID: 11,
					provider:        normalProv,
				}, nil
			},
			exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
				exhaustCalls++
				return db.TaskLLMTransition{}, nil
			},
		}

		events, err := collectTaskLLMStream(streamTaskLLM(ctx, "7", llm.CompletionRequest{}, hooks))
		if len(events) != 1 || events[0].Text != "partial" || err == nil {
			t.Fatalf("committed quota stream = events %+v, err %v; want partial output and error", events, err)
		}
		if !isTaskLLMRuntimeError(err) {
			t.Fatalf("committed escalated quota error lost taskLLMError wrapping: %T %v", err, err)
		}
		if isTaskLLMChainExhausted(err) {
			t.Fatalf("escalated quota error must not mark the task chain exhausted: %v", err)
		}
		if !errors.Is(err, quota) {
			t.Fatalf("error %v does not wrap original quota cause %v", err, quota)
		}
		if retryableWorkerModelError(harness.ReasonModelError, err) {
			t.Fatal("engine must not replay the worker run after a committed escalated quota error")
		}
		if stallEscalationFrom(ctx) != nil {
			t.Fatal("committed quota error must disable stall escalation for the run")
		}
		if escProv.calls != 1 || normalProv.calls != 0 {
			t.Fatalf("committed stream was replayed: esc=%d normal=%d, want 1 and 0", escProv.calls, normalProv.calls)
		}
		if exhaustCalls != 0 {
			t.Fatalf("escalated quota failure must not alter the task chain (exhaust called %d times)", exhaustCalls)
		}

		// Subsequent calls on the same run stay on the normal profile.
		nextEvents, nextErr := collectTaskLLMStream(streamTaskLLM(ctx, "7", llm.CompletionRequest{}, hooks))
		if nextErr != nil || len(nextEvents) != 1 || nextEvents[0].Text != "normal" {
			t.Fatalf("follow-up call after fallback = events %+v, err %v", nextEvents, nextErr)
		}
		if escProv.calls != 1 || normalProv.calls != 1 {
			t.Fatalf("follow-up calls: esc=%d normal=%d, want 1 and 1", escProv.calls, normalProv.calls)
		}
	})

	t.Run("uncommitted quota falls back cleanly to normal profile", func(t *testing.T) {
		esc := &stallEscalation{profileID: 99, normalID: 11}
		ctx := context.WithValue(context.Background(), stallEscalationKey{}, esc)
		escProv := &scriptedLLMProvider{
			events: []llm.StreamEvent{{Type: llm.SEMessageStart}},
			err:    quota,
		}
		normalProv := &scriptedLLMProvider{
			events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: "fallback-ok"}},
		}
		exhaustCalls := 0
		hooks := taskLLMStreamHooks{
			current: func(ctx context.Context) (taskLLMSelection, error) {
				if e := stallEscalationFrom(ctx); e != nil {
					return taskLLMSelection{
						profileID:       0,
						sourceID:        e.profileID,
						healthProfileID: e.profileID,
						provider:        escProv,
						escalation:      e,
					}, nil
				}
				return taskLLMSelection{
					profileID:       11,
					sourceID:        11,
					healthProfileID: 11,
					provider:        normalProv,
				}, nil
			},
			exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
				exhaustCalls++
				return db.TaskLLMTransition{}, nil
			},
		}

		events, err := collectTaskLLMStream(streamTaskLLM(ctx, "7", llm.CompletionRequest{}, hooks))
		if err != nil {
			t.Fatalf("uncommitted quota error should fall back cleanly, got %v", err)
		}
		if len(events) == 0 || events[len(events)-1].Text != "fallback-ok" {
			t.Fatalf("fallback events = %+v, want fallback-ok", events)
		}
		if stallEscalationFrom(ctx) != nil {
			t.Fatal("uncommitted quota fallback must disable stall escalation for the run")
		}
		if escProv.calls != 1 || normalProv.calls != 1 {
			t.Fatalf("provider calls: esc=%d normal=%d, want 1 and 1", escProv.calls, normalProv.calls)
		}
		if exhaustCalls != 0 {
			t.Fatalf("uncommitted escalation fallback must not alter the task chain (exhaust called %d times)", exhaustCalls)
		}
	})

	t.Run("committed quota after context cancel preserves taskLLMError wrapping", func(t *testing.T) {
		esc := &stallEscalation{profileID: 99, normalID: 11}
		baseCtx := context.WithValue(context.Background(), stallEscalationKey{}, esc)
		ctx, cancel := context.WithCancel(baseCtx)
		prov := &committedQuotaCancelProvider{cancel: cancel}
		exhaustCalls := 0
		hooks := taskLLMStreamHooks{
			current: func(ctx context.Context) (taskLLMSelection, error) {
				return taskLLMSelection{
					profileID:       0,
					sourceID:        esc.profileID,
					healthProfileID: esc.profileID,
					provider:        prov,
					escalation:      esc,
				}, nil
			},
			exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
				exhaustCalls++
				return db.TaskLLMTransition{}, nil
			},
		}

		events, err := collectTaskLLMStream(streamTaskLLM(ctx, "7", llm.CompletionRequest{}, hooks))
		if len(events) != 1 || events[0].Text != "partial output" || err == nil {
			t.Fatalf("committed cancelled quota stream = events %+v, err %v", events, err)
		}
		if !isTaskLLMRuntimeError(err) || isTaskLLMChainExhausted(err) {
			t.Fatalf("committed cancelled escalated quota error = %T %v, want non-exhausted taskLLMError", err, err)
		}
		if retryableWorkerModelError(harness.ReasonModelError, err) {
			t.Fatal("engine must not replay after a committed cancelled escalated quota error")
		}
		if stallEscalationFrom(baseCtx) == nil {
			t.Fatal("cancelled call must not disable stall escalation")
		}
		if exhaustCalls != 0 {
			t.Fatalf("exhaust called %d times, want 0", exhaustCalls)
		}
	})
}

// A cancelled call is no failure of the profile.
func TestStallEscalationKeepsProfileWhenCancelled(t *testing.T) {
	l := newStallLab(t, nil)
	ctx := l.escalated(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, _, err := l.worker().Complete(cancelled, stallRequest()); err == nil {
		t.Fatal("a cancelled call succeeded")
	}
	if _, err := drainStream(l.worker(), cancelled); err == nil {
		t.Fatal("a cancelled stream succeeded")
	}
	if stallEscalationFrom(ctx) == nil || len(l.normal.take()) != 0 {
		t.Fatal("the run left the escalation profile")
	}
	l.wantTraces(t, [2]int64{l.normal.id, l.esc.id})
}

// An escalated call has no chain semantics (profileID 0), so quota that runs out after
// output marks no profile of the chain. Its breaker is the escalation profile's.
func TestStallEscalationSelection(t *testing.T) {
	l := newStallLab(t, nil)
	sel, err := l.worker().currentFor(l.escalated(t))
	if err != nil || sel.profileID != 0 || sel.healthProfileID != l.esc.id || sel.sourceID != l.esc.id {
		t.Fatalf("selection = %+v, %v", sel, err)
	}
}

func TestStallEscalationProfileDeletedDuringRun(t *testing.T) {
	l := newStallLab(t, nil)
	ctx := l.escalated(t)
	if err := l.s.m.pg.DeleteProfile(l.esc.id); err != nil {
		t.Fatal(err)
	}
	l.s.invalidateProfileAgents()
	if _, _, _, err := l.worker().Complete(ctx, stallRequest()); err != nil {
		t.Fatal(err)
	}
	if normal, esc := len(l.normal.take()), len(l.esc.take()); normal != 1 || esc != 0 {
		t.Fatalf("normal model called %d times, escalation model %d; want 1 and 0", normal, esc)
	}
	l.wantTraces(t, [2]int64{l.normal.id, l.esc.id}, [2]int64{l.esc.id, l.normal.id})
}

// Calls of one run that fail at the same time are all replayed and leave one trace.
func TestStallEscalationConcurrentFailures(t *testing.T) {
	l := newStallLab(t, nil)
	ctx := l.escalated(t)
	const calls = 5
	var inFlight, done sync.WaitGroup
	inFlight.Add(calls)
	l.esc.failWith(func(w http.ResponseWriter, r *http.Request) bool {
		inFlight.Done()
		inFlight.Wait()
		return stallQuotaError(w, r)
	})
	for range calls {
		done.Go(func() {
			if _, _, _, err := l.worker().Complete(ctx, stallRequest()); err != nil {
				t.Error(err)
			}
		})
	}
	done.Wait()
	if normal, esc := len(l.normal.take()), len(l.esc.take()); normal != calls || esc != calls {
		t.Fatalf("normal model called %d times, escalation model %d; want %d each", normal, esc, calls)
	}
	l.wantTraces(t, [2]int64{l.normal.id, l.esc.id}, [2]int64{l.esc.id, l.normal.id})
}

// An exhausted chain stops an unbound worker, escalated or not.
func TestStallEscalationExhaustedChainStops(t *testing.T) {
	l := newStallLab(t, nil)
	ctx := l.escalated(t)
	num, _ := parseTaskID(l.task.ID)
	if _, err := l.s.m.pg.MarkTaskLLMProfileQuotaExhausted(num, l.normal.id, "insufficient_quota"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := l.worker().Complete(ctx, stallRequest()); !isTaskLLMChainExhausted(err) {
		t.Fatalf("running worker: %v, want an exhausted chain", err)
	}
	next := l.s.withStallEscalation(context.Background(), l.task, l.intent(t))
	if _, _, _, err := l.worker().Complete(next, stallRequest()); !isTaskLLMChainExhausted(err) {
		t.Fatalf("next worker: %v, want an exhausted chain", err)
	}
	if n := len(l.esc.take()); n != 0 {
		t.Fatalf("the escalation model answered %d calls of a stopped task", n)
	}
}

// Escalation wins over a profile bound to the worker agent and over the rotation pin.
func TestStallEscalationBeatsBindingAndPin(t *testing.T) {
	l := newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) { opts.LLMProfileIDs = nil })
	if err := l.s.m.pg.SetAgentLLMProfile("worker", &l.normal.id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.s.m.pg.SetAgentLLMProfile("worker", nil) })
	l.s.invalidateProfileAgents()
	l.want(t, "no dead end", 1, 0)
	l.ended(t, "exhausted", 1)
	l.want(t, "two dead ends", 0, 1)
	l.wantTraces(t, [2]int64{l.normal.id, l.esc.id})
	l.esc.failWith(stallQuotaError)
	l.want(t, "quota on the escalation profile", 1, 1)

	on := true
	l = newStallLab(t, func(_ *stallLab, opts *db.TaskCreateOptions) { opts.LLMRotate = &on })
	ctx := withLLMProfilePin(l.escalated(t), l.normal.id)
	if _, _, _, err := l.worker().Complete(ctx, stallRequest()); err != nil || len(l.esc.take()) != 1 {
		t.Fatalf("a pinned run did not escalate: %v", err)
	}
}

// Only the worker run escalates: the planner of the same task keeps its profile.
func TestStallEscalationLeavesPlanner(t *testing.T) {
	l := newStallLab(t, nil)
	l.ended(t, "exhausted", 2)
	l.want(t, "two dead ends", 0, 1)
	planner := &taskLLMRuntime{s: l.s, taskID: l.task.ID, agentKey: "planner"}
	if _, _, _, err := planner.Complete(l.s.engine.execContextFor(context.Background(), l.task.ID), stallRequest()); err != nil {
		t.Fatal(err)
	}
	if normal, esc := len(l.normal.take()), len(l.esc.take()); normal != 1 || esc != 0 {
		t.Fatalf("planner: normal model called %d times, escalation model %d; want 1 and 0", normal, esc)
	}
}

// The calls of an escalated run are metered under the escalation profile, which is what
// the budget prices them by.
func TestStallEscalationUsage(t *testing.T) {
	l := newStallLab(t, nil)
	l.ended(t, "exhausted", 2)
	l.want(t, "two dead ends", 0, 1)
	var profile string
	var in, out int
	if err := l.s.m.pg.QueryRow(`SELECT profile_name, input_tokens, output_tokens FROM llm_usage WHERE task_id=$1`, l.task.ID).Scan(&profile, &in, &out); err != nil {
		t.Fatal(err)
	}
	if profile != l.esc.name || in != 11 || out != 3 {
		t.Fatalf("usage = %s %d/%d, want %s 11/3", profile, in, out, l.esc.name)
	}
}

// The output cap of a turn is the escalation profile's own, also when neither profile
// sets one or only one does. A summary keeps its smaller cap.
func TestStallEscalationOutputCap(t *testing.T) {
	for _, tc := range []struct{ session, own, request, want int }{
		{4096, 64000, 4096, 64000},
		{0, 64000, defaultTurnMaxTokens, 64000},
		{4096, 0, 4096, defaultTurnMaxTokens},
		{0, 0, defaultTurnMaxTokens, defaultTurnMaxTokens},
		{64000, 8192, 64000, 8192},
		{64000, 8192, 20000, 8192},
		{64000, 32000, 20000, 20000},
	} {
		e := &stallEscalation{sessionCap: turnMaxTokens(tc.session), ownCap: turnMaxTokens(tc.own)}
		if got := e.request(llm.CompletionRequest{MaxTokens: tc.request}).MaxTokens; got != tc.want {
			t.Errorf("%+v: cap %d", tc, got)
		}
	}
	// defaultTurnMaxTokens is what the harness sends for a session without a cap.
	l := newStallLab(t, nil)
	if _, err := l.s.m.pg.Exec(`UPDATE llm_profiles SET max_tokens=0 WHERE id=$1`, l.normal.id); err != nil {
		t.Fatal(err)
	}
	l.runIntent(t, l.intent(t).ID)
	if calls := l.normal.take(); len(calls) != 1 || calls[0].MaxTokens != defaultTurnMaxTokens {
		t.Fatalf("calls = %+v, want the cap %d", calls, defaultTurnMaxTokens)
	}
}

// An intent counts as a dead end unless its end said nothing about the approach. A
// reopened one counts its earlier end through the checkpoint the platform wrote. The
// stop texts are the engine's.
func TestStallEscalationReopenedIntent(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(l *stallLab, id int64)
		state string
		want  int
	}{
		{"no result", func(*stallLab, int64) {}, "exhausted", 1},
		{"no quota left", func(l *stallLab, _ int64) { l.normal.failWith(stallQuotaError) }, "blocked", 0},
		{"planner stop", func(l *stallLab, id int64) {
			l.normal.failWith(func(_ http.ResponseWriter, r *http.Request) bool {
				if err := l.s.engine.KillWork(id); err != nil {
					t.Error(err)
				}
				<-r.Context().Done()
				return true
			})
		}, "stopped", 0},
		{"end of the task", func(l *stallLab, _ int64) {
			l.normal.failWith(func(_ http.ResponseWriter, r *http.Request) bool {
				l.s.engine.cancelExec(l.task.ID, agent.AbortSettleDrainTimeout)
				<-r.Context().Done()
				return true
			})
		}, "exhausted", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newStallLab(t, nil)
			id := l.intent(t).ID
			dir := filepath.Join(l.s.m.dir, "tasks", l.task.ID, fmt.Sprintf("i%d", id))
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			tc.setup(l, id)
			l.runIntent(t, id)
			if n, err := l.task.Store.GetNode(id); err != nil || n.State != tc.state {
				t.Fatalf("intent = %+v, %v; want %s", n, err, tc.state)
			}
			if facts, err := l.task.Store.FactsYielded(id); err != nil || len(facts) != 1 {
				t.Fatalf("facts = %v, %v; want the automatic checkpoint", facts, err)
			}
			if rows, err := l.task.Store.DeadEnds(10); err != nil || len(rows) != tc.want {
				t.Fatalf("dead ends = %+v, %v; want %d", rows, err, tc.want)
			}
			if got, err := l.task.Store.StalledIntents(context.Background(), 0); err != nil || got != tc.want {
				t.Fatalf("stalled before the rerun = %d, %v; want %d", got, err, tc.want)
			}
			if ok, err := l.task.Store.ReopenIntent(id); err != nil || !ok {
				t.Fatalf("reopen = %v, %v", ok, err)
			}
			if got, err := l.task.Store.StalledIntents(context.Background(), id); err != nil || got != tc.want {
				t.Fatalf("stalled = %d, %v; want %d", got, err, tc.want)
			}
		})
	}
}

// POST /api/tasks stores the field; 0 and an absent field stay different.
func TestCreateTaskEscalationProfile(t *testing.T) {
	g := newGateServer(t)
	profile, err := g.m.pg.SaveProfile(&db.LLMProfile{Name: fmt.Sprintf("stall-api-%d", time.Now().UnixNano()), Format: "openai", Model: "m", APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = g.m.pg.DeleteProfile(profile) })
	zero := int64(0)
	for _, tc := range []struct {
		field string
		code  int
		want  *int64
	}{
		{``, 201, nil},
		{`,"escalation_llm_profile_id":0`, 201, &zero},
		{fmt.Sprintf(`,"escalation_llm_profile_id":%d`, profile), 201, &profile},
		{`,"escalation_llm_profile_id":-1`, 400, nil},
		{`,"escalation_llm_profile_id":999999999`, 400, nil},
	} {
		code, body := g.do(t, "POST", "/api/tasks", `{"description":"stall create","goal":"`+gateTestGoal+`"`+tc.field+`}`)
		if code != tc.code {
			t.Fatalf("%q: %d %v, want %d", tc.field, code, body, tc.code)
		}
		if code != 201 {
			continue
		}
		id, _ := body["id"].(string)
		g.cleanupTask(t, id)
		task, _ := g.m.Task(id)
		opts, err := task.Store.LaunchOptions(context.Background())
		if err != nil || !reflect.DeepEqual(opts.EscalationLLMProfileID, tc.want) {
			t.Fatalf("%q: stored %+v, %v", tc.field, opts, err)
		}
	}
}
