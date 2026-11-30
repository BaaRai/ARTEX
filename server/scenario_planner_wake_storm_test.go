package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmreplay"
)

// The scenario tests of this package run the real Engine, the real task router and the real
// agents against a replay server, through LLM profiles stored in the test database whose base
// URL is the replay endpoint. Nothing in package server is changed for them: they are
// in-package tests that read the unexported engine state the other server tests read.
//
// This file holds the shared rig and the planner wake-storm scenario. Every package-level
// identifier of the scenario files starts with scn.

const (
	scnModel = "scn-replay-model"
	// scnFixtureDir is where the fixtures live, relative to this package.
	scnFixtureDir = "../llmreplay/testdata/fixtures"
	// scnWaitLimit bounds every wait on an observed event; a run that is healthy never reaches it.
	scnWaitLimit = 30 * time.Second
)

// ---- the wire

// scnWire is a replay server behind a loopback listener. The server's own observations
// (exchanges: lane, step, section sizes) are what the scenarios read. In front of it a tap
// keeps each request body, per session id, for the lifetime of the test: the requests of one
// session are sequential, so a session's bodies are in the order it sent them, which holds
// however many sessions run at once. Bodies are only ever inspected, never printed.
type scnWire struct {
	srv *llmreplay.Server
	ts  *httptest.Server

	mu       sync.Mutex
	sessions map[string][][]byte
}

// scnStartWire serves a tracked fixture. The test fails when a request matched no lane, ran a
// lane past its script or was refused.
func scnStartWire(t *testing.T, fixture string) *scnWire {
	t.Helper()
	f, err := llmreplay.LoadFile(filepath.Join(scnFixtureDir, fixture+".json"))
	if err != nil {
		t.Fatalf("fixture %s does not load: %v", fixture, err)
	}
	if vs := llmreplay.Lint(f); len(vs) > 0 {
		t.Fatalf("fixture %s is not safe: %v", fixture, &llmreplay.LintError{Violations: vs})
	}
	srv, err := llmreplay.New(llmreplay.Config{
		Fixture:       f,
		SessionHeader: llmreplay.DefaultSessionHeader,
		ReportedModel: scnModel,
	})
	if err != nil {
		t.Fatalf("llmreplay.New: %v", err)
	}
	w := &scnWire{srv: srv, sessions: map[string][][]byte{}}
	w.ts = httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(func() {
		// The server first: it releases requests a stall fault holds.
		if err := srv.Close(); err != nil {
			t.Errorf("replay server: %v", err)
		}
		w.ts.Close()
		srv.CheckClean(t)
	})
	return w
}

func (w *scnWire) serve(rw http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(rw, r.Body, llmreplay.MaxRequestBytes))
	if err != nil {
		http.Error(rw, "tap: request body could not be read", http.StatusBadRequest)
		return
	}
	id := r.Header.Get(llmreplay.DefaultSessionHeader)
	w.mu.Lock()
	w.sessions[id] = append(w.sessions[id], body)
	w.mu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(body))
	w.srv.ServeHTTP(rw, r)
}

func (w *scnWire) url() string { return w.ts.URL }

// bodies returns the request bodies one session sent, in the order it sent them.
func (w *scnWire) bodies(session string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, len(w.sessions[session]))
	for i, b := range w.sessions[session] {
		out[i] = string(b)
	}
	return out
}

// requests returns the exchanges of one lane, in arrival order.
func (w *scnWire) requests(lane string) []llmreplay.Exchange {
	var out []llmreplay.Exchange
	for _, ex := range w.srv.Exchanges() {
		if ex.Lane == lane {
			out = append(out, ex)
		}
	}
	return out
}

// ---- the world: manager, server, profile, task

// scnLeakCheck fails the test when a goroutine of the engine or of the replay server outlives
// it. It counts the goroutines that run the given functions before the test and again after
// its cleanups, so goroutines of other tests do not count. Call it first: cleanups run last
// in first out, so this one runs last.
func scnLeakCheck(t *testing.T) {
	t.Helper()
	markers := []string{
		"server.(*Engine).plannerLoop", "server.(*Engine).workerLoop", "server.(*Engine).deadlineCoordinator",
		"llmreplay.(*Server)", "net/http/httptest.(*Server)",
	}
	count := func() map[string]int {
		var b strings.Builder
		if err := pprof.Lookup("goroutine").WriteTo(&b, 2); err != nil {
			t.Fatalf("goroutine profile: %v", err)
		}
		out := map[string]int{}
		for _, g := range strings.Split(b.String(), "\n\n") {
			for _, m := range markers {
				if strings.Contains(g, m) {
					out[m]++
				}
			}
		}
		return out
	}
	before := count()
	t.Cleanup(func() {
		deadline := time.Now().Add(10 * time.Second)
		for {
			after := count()
			var left []string
			for _, m := range markers {
				if after[m] > before[m] {
					left = append(left, fmt.Sprintf("%s: %d before, %d after", m, before[m], after[m]))
				}
			}
			if len(left) == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Errorf("goroutines left behind: %s", strings.Join(left, "; "))
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}

// scnOpenManager opens a manager with the given data directory on the test database. The
// returned function closes it and is safe to call more than once; it is also registered as a
// cleanup, so a scenario that closes the manager early (a restart) does not close it twice.
func scnOpenManager(t *testing.T, dir string) (*Manager, func()) {
	t.Helper()
	dsn := testDSN()
	if dsn == "" {
		t.Skip("no database configured (set ARTEX_PG_DSN)")
	}
	m, err := NewManager(dir, "", dsn)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	var once sync.Once
	closeManager := func() {
		once.Do(func() {
			if err := m.Close(); err != nil {
				t.Errorf("close the manager: %v", err)
			}
		})
	}
	t.Cleanup(closeManager)
	return m, closeManager
}

// scnNewManager opens a manager on the test database.
func scnNewManager(t *testing.T) *Manager {
	t.Helper()
	m, _ := scnOpenManager(t, t.TempDir())
	return m
}

// scnNewServer builds a server around the manager with a context that is already cancelled,
// the way the other tests do: its background loops (scheduler, notifier, archive worker) end
// at once, and the scenario starts the engine for its own task with Engine.Run.
func scnNewServer(t *testing.T, m *Manager) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	dir := t.TempDir()
	s := New(ctx, m, dir, dir, dir)
	t.Cleanup(s.archiveWG.Wait)
	return s
}

// scnProfile stores an LLM profile whose base URL is a replay endpoint. The profile talks the
// OpenAI chat dialect (format ollama, no key), sends the session id in the replay server's
// session header, and retries on a 1 ms interval so a fault does not slow the test down.
func scnProfile(t *testing.T, m *Manager, name, baseURL string, edit func(*db.LLMProfile)) int64 {
	t.Helper()
	p := &db.LLMProfile{
		Name: fmt.Sprintf("scn-%s-%d", name, time.Now().UnixNano()), Format: "ollama", Model: scnModel,
		BaseURL: baseURL, Streaming: true, SessionHeaderKey: llmreplay.DefaultSessionHeader, ContextWindowK: 200,
		Retry: db.RetryOverride{
			Connect: db.RetryRule{IntervalMS: 1}, Empty: db.RetryRule{IntervalMS: 1}, Stream: db.RetryRule{IntervalMS: 1},
		},
	}
	if edit != nil {
		edit(p)
	}
	id, err := m.pg.SaveProfile(p)
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	t.Cleanup(func() {
		if err := m.pg.DeleteProfile(id); err != nil {
			t.Errorf("remove the profile: %v", err)
		}
	})
	return id
}

// scnTask creates a task whose LLM chain is the given profiles. When the test ends the engine
// stops the task's goroutines and waits for them, then the task and its usage rows go.
func scnTask(t *testing.T, m *Manager, s *Server, description, goal string, profiles ...int64) *Task {
	t.Helper()
	resetLLMFailStreaksForTest()
	t.Cleanup(resetLLMFailStreaksForTest)
	task, err := m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{LLMProfileIDs: profiles})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	t.Cleanup(func() {
		s.engine.StopTask(task.ID)
		if _, err := m.pg.Exec(`DELETE FROM llm_usage WHERE task_id = $1`, task.ID); err != nil {
			t.Errorf("remove the usage rows: %v", err)
		}
		if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true, DeleteLLMRecords: true}); err != nil {
			t.Errorf("remove the task: %v", err)
		}
	})
	return task
}

// scnGoal adds an open goal to the task, the way the goal API does: without one the planner
// does not run (the goalless branch of Engine.plannerLoop).
func scnGoal(t *testing.T, task *Task, text string) int64 {
	t.Helper()
	id, err := task.Store.AddGoal(map[string]any{"text": text}, "human")
	if err != nil {
		t.Fatalf("AddGoal: %v", err)
	}
	if origin, _ := task.Store.OriginFactID(); origin > 0 {
		if err := task.Store.Link(origin, db.RelSpawns, id); err != nil {
			t.Fatalf("link the goal to the task root: %v", err)
		}
	}
	return id
}

// scnWait polls an observed condition until it holds. It is not a sleep: the limit is only
// the bound after which a broken run fails instead of hanging.
func scnWait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(scnWaitLimit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", scnWaitLimit, what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// scnStays checks that a value does not change for the whole window; it fails with the
// changed value. It is the negative half of a "no further call" assertion and is bounded by
// the window, not by an event.
func scnStays(t *testing.T, what string, window time.Duration, value func() int, want int) {
	t.Helper()
	end := time.Now().Add(window)
	for time.Now().Before(end) {
		if got := value(); got != want {
			t.Fatalf("%s changed to %d within %v, want it to stay %d", what, got, window, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// scnUsageRow is one llm_usage row, the columns the scenarios read.
type scnUsageRow struct {
	Worker, Profile, Purpose, Status, Reason, Provider string
	IntentID                                           int64
	Attempt                                            int
	Input, Output                                      int
}

// scnUsage reads the usage rows of a task, oldest first.
func scnUsage(t *testing.T, m *Manager, taskID string) []scnUsageRow {
	t.Helper()
	rows, err := m.pg.Query(`SELECT COALESCE(worker,''), COALESCE(profile_name,''), purpose, COALESCE(status,''), reason, provider, intent_id, attempt, input_tokens, output_tokens
 FROM llm_usage WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		t.Fatalf("read the usage rows: %v", err)
	}
	defer rows.Close()
	var out []scnUsageRow
	for rows.Next() {
		var u scnUsageRow
		if err := rows.Scan(&u.Worker, &u.Profile, &u.Purpose, &u.Status, &u.Reason, &u.Provider, &u.IntentID, &u.Attempt, &u.Input, &u.Output); err != nil {
			t.Fatalf("scan a usage row: %v", err)
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("read the usage rows: %v", err)
	}
	return out
}

// ---- scenario: planner wake storm

// A burst of notifications must not turn into a burst of planner calls. The engine coalesces
// every notification that arrives inside one debounce window into one planning round
// (Engine.plannerLoop, "debounce: coalesce a burst of changes into one planning round"), so a
// burst of 200 costs exactly one planner request on the wire, and what the notifications
// carried is consumed by that round and not left behind to wake the planner again.
func TestScnPlannerWakeStorm(t *testing.T) {
	scnLeakCheck(t)
	w := scnStartWire(t, "planner-wake-storm")
	m := scnNewManager(t)
	s := scnNewServer(t, m)
	profile := scnProfile(t, m, "planner", w.url(), nil)
	task := scnTask(t, m, s, "wake storm", "scenario goal", profile)
	scnGoal(t, task, "scenario goal")

	// A finished intent for the "done" and "finding" notifications to name.
	finished, err := task.Store.AddIntent(map[string]any{"summary": "finished earlier"}, 1, nil, "scenario")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentState(finished, "done"); err != nil {
		t.Fatal(err)
	}

	planner := func() int { return len(w.requests("planner")) }
	quiet := func() bool { return s.engine.ActiveLLMCalls(task.ID) == 0 }
	pending := func() int {
		task.trigMu.Lock()
		defer task.trigMu.Unlock()
		return len(task.pendingTriggers)
	}

	// Starting the task with no active intent kicks one planning round.
	s.engine.Run(t.Context(), task)
	scnWait(t, "the first planner round", func() bool { return planner() == 1 && quiet() })

	// storm sends 200 notifications from four goroutines released together: 50 of each of
	// done, finding and plain notifications, and 50 more done.
	storm := func() {
		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for i := range 50 {
					switch g {
					case 0, 3:
						task.NotifyDone(finished)
					case 1:
						task.NotifyFinding(finished, "finding "+strconv.Itoa(i))
					default:
						task.Notify()
					}
				}
			}()
		}
		close(start)
		wg.Wait()
	}
	// window is longer than the debounce plus a round: a second round caused by the burst
	// would start inside it.
	window := s.engine.debounce + 700*time.Millisecond

	for burst, want := range []int{2, 3} {
		storm()
		scnWait(t, fmt.Sprintf("the planner round of burst %d", burst+1), func() bool { return planner() == want && quiet() })
		if got := pending(); got != 0 {
			t.Fatalf("burst %d: %d trigger event(s) were left for another round", burst+1, got)
		}
		scnStays(t, fmt.Sprintf("planner requests after burst %d", burst+1), window, planner, want)
	}

	// Every planner request was one logical round: one usage row each, with the scripted tokens.
	rows := scnUsage(t, m, task.ID)
	if len(rows) != 3 {
		t.Fatalf("usage rows = %d, want 3 (one per planner request): %+v", len(rows), rows)
	}
	for i, r := range rows {
		if r.Worker != "planner" || r.Input != 900 || r.Output != 12 {
			t.Errorf("usage row %d = %+v, want a planner row with the scripted 900/12 tokens", i, r)
		}
	}
	// The size of each planner request on the wire: the kick-off request and the two burst
	// requests, in arrival order.
	//
	// The ceiling is from one measured run: the kick-off request was 54217 bytes and each burst
	// request 88368 bytes (the two burst requests were equal), plus about 8% headroom on the
	// larger value, rounded up to 96000. A burst of 200 events must not grow the prompt with
	// the event count; a request above the ceiling means the trigger lines are no longer
	// coalesced or bounded.
	//
	// A burst request carries the kick-off request plus its trigger lines: 88368 - 54217 =
	// 34151 bytes were measured. The margin is that difference plus about 15%, rounded up to
	// 40000, so a second copy of the trigger section or an unbounded line each show up as a
	// failure while a small change of wording does not.
	const (
		requestCeiling = 96000
		burstMargin    = 40000
	)
	reqs := w.requests("planner")
	if len(reqs) != 3 {
		t.Fatalf("planner exchanges = %d, want 3", len(reqs))
	}
	for i, ex := range reqs {
		if ex.BodyBytes > requestCeiling {
			t.Errorf("planner request %d is %d wire bytes, want at most %d", i+1, ex.BodyBytes, requestCeiling)
		}
	}
	for i, ex := range reqs[1:] {
		if ex.BodyBytes > reqs[0].BodyBytes+burstMargin {
			t.Errorf("burst request %d is %d wire bytes, more than %d above the kick-off request (%d)", i+1, ex.BodyBytes, burstMargin, reqs[0].BodyBytes)
		}
	}
	if c := w.srv.Counts(); c.Matched != 3 {
		t.Errorf("the replay server answered %d requests, want 3", c.Matched)
	}
}
