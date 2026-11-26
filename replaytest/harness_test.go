package replaytest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmrec"
	"github.com/mkilijanek/artex/llmreplay"
)

// This file is the glue between the replay server and real ARTEX code: the
// provider is built by agent.Config.NewProvider, wrapped by llmrec like in the
// server, and driven by a real worker or planner on a real database. Only the
// exported API of the project is used, and no SDK package is imported.

// flagNames are the seven switches a variant stamps (the order is the stamp's).
var flagNames = []string{
	"ARTEX_WORKER_CONTEXT", "ARTEX_BOUNDED_CONTEXT", "ARTEX_CACHE_PREFIX", "ARTEX_COMPACTION_MEMO",
	"ARTEX_DATA_ENVELOPE", "ARTEX_TOOL_RAG", "ARTEX_BUDGET",
}

// setFlags makes the seven flags exactly what set says: a flag that is not in
// set is unset, never inherited from the process, so a variant cannot pick up
// a value from the environment of the person who runs the tests.
func setFlags(t *testing.T, set map[string]string) {
	t.Helper()
	known := map[string]bool{}
	for _, n := range flagNames {
		known[n] = true
	}
	for n := range set {
		if !known[n] {
			t.Fatalf("%s is not one of the stamped flags", n)
		}
	}
	for _, n := range flagNames {
		t.Setenv(n, "") // registers the restore of the original state
		if v, ok := set[n]; ok {
			if err := os.Setenv(n, v); err != nil {
				t.Fatalf("set %s: %v", n, err)
			}
		} else if err := os.Unsetenv(n); err != nil {
			t.Fatalf("unset %s: %v", n, err)
		}
	}
}

// effectiveFlags reads the flags back from the process: "unset" or the value.
func effectiveFlags() map[string]string {
	out := map[string]string{}
	for _, n := range flagNames {
		if v, ok := os.LookupEnv(n); ok {
			out[n] = v
		} else {
			out[n] = "unset"
		}
	}
	return out
}

// ---- fixtures written in code

const (
	// markerAlpha is the harness-chosen literal that selects the worker lane: the
	// intent summary carries it, and it survives every launch variant.
	markerAlpha = "FIXTURE-INTENT-ALPHA"
	modelName   = "replay-model"
)

func fixtureDoc(id, dialects, usageMode string, allowed []string, lanes ...string) string {
	return `{"schema":"artex.llmreplay/v1","id":` + jsonStr(id) + `,"description":"harness fixture","provenance":{"kind":"synthetic"},` +
		`"dialect":` + dialects + `,"usage":{"mode":"` + usageMode + `"},"tools_allowed":` + jsonOf(allowed) + `,` +
		`"lanes":[` + strings.Join(lanes, ",") + `]}`
}

func laneDoc(name, match string, perSession bool, onExhausted string, steps ...string) string {
	ex := ""
	if onExhausted != "" {
		ex = `,"on_exhausted":"` + onExhausted + `"`
	}
	return fmt.Sprintf(`{"name":%s,"match":%s,"per_session":%v%s,"steps":[%s]}`, jsonStr(name), match, perSession, ex, strings.Join(steps, ","))
}

func workerMatch(marker string) string {
	return `{"session_role":"worker","contains":` + jsonStr(marker) + `}`
}

func textStep(text, usage string) string {
	return `{"respond":{"text":` + jsonStr(text) + `,"stop":"end_turn"}` + usageField(usage) + `}`
}

func toolStep(usage string, calls ...string) string {
	return `{"respond":{"tool_calls":[` + strings.Join(calls, ",") + `],"stop":"tool_use"}` + usageField(usage) + `}`
}

func call(name, input string) string {
	return `{"name":` + jsonStr(name) + `,"input":` + input + `}`
}

func faultStep(fault string) string { return `{"fault":` + fault + `}` }

func usageField(usage string) string {
	if usage == "" {
		return ""
	}
	return `,"usage":` + usage
}

func jsonStr(s string) string { return jsonOf(s) }

func jsonOf(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only plain strings and string lists are encoded here
	}
	return string(b)
}

// loadFixture loads a fixture and runs the safety linter on it: nothing the
// harness serves has skipped the linter.
func loadFixture(t *testing.T, doc string) *llmreplay.Fixture {
	t.Helper()
	f, err := llmreplay.Load([]byte(doc))
	if err != nil {
		t.Fatalf("fixture does not load: %v", err)
	}
	if vs := llmreplay.Lint(f); len(vs) > 0 {
		t.Fatalf("fixture is not safe: %v", &llmreplay.LintError{Violations: vs})
	}
	return f
}

// ---- the wire

// wire is a replay server on a loopback listener with a tap in front of it.
// The tap keeps each request body for the lifetime of the test so a test can
// look at what the adapter really sent; bodies are never written anywhere.
type wire struct {
	srv *llmreplay.Server
	ts  *httptest.Server

	mu       sync.Mutex
	bodies   [][]byte
	sessions []string
	// inFlight counts the requests the tap is holding now; overlapped latches when a request
	// arrived while another was held.
	inFlight   int
	overlapped bool
}

// startWire serves the fixture. The server must end the test clean: a request
// that matched no lane, ran a lane past its script or was refused fails the
// test when it ends.
func startWire(t *testing.T, doc string, placeholders map[string]string) *wire {
	t.Helper()
	srv, err := llmreplay.New(llmreplay.Config{
		Fixture:       loadFixture(t, doc),
		Placeholders:  placeholders,
		SessionHeader: llmreplay.DefaultSessionHeader,
		ReportedModel: modelName,
	})
	if err != nil {
		t.Fatalf("llmreplay.New: %v", err)
	}
	w := &wire{srv: srv}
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

func (w *wire) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	w.inFlight++
	if w.inFlight > 1 {
		w.overlapped = true
	}
	w.mu.Unlock()
	defer func() {
		w.mu.Lock()
		w.inFlight--
		w.mu.Unlock()
	}()
	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(rw, "tap: request body could not be read", http.StatusBadRequest)
		return
	}
	w.mu.Lock()
	w.bodies = append(w.bodies, body)
	w.sessions = append(w.sessions, r.Header.Get(llmreplay.DefaultSessionHeader))
	w.mu.Unlock()
	r.Body = io.NopCloser(bytes.NewReader(body))
	w.srv.ServeHTTP(rw, r)
}

func (w *wire) url() string { return w.ts.URL }

func (w *wire) exchanges() []llmreplay.Exchange { return w.srv.Exchanges() }

// request is an exchange and what went with it: the body, and the session id
// the adapter put in the session header.
type request struct {
	llmreplay.Exchange
	Body    []byte
	Session string
}

// pairingError says why bodies and exchanges cannot be paired by arrival: two requests were
// in flight at once on this wire, so the order in which the tap saw them need not be the
// order in which the server recorded them.
func (w *wire) pairingError() error {
	w.mu.Lock()
	overlapped := w.overlapped
	w.mu.Unlock()
	if overlapped || w.srv.PeakInFlight() > 1 {
		return errors.New("two requests were in flight at once on one wire: bodies and exchanges are paired by arrival index, which is only valid for sequential runs")
	}
	return nil
}

// requests pairs every exchange with its body. The pairing is by arrival index, which is
// valid only while the requests of the run are sequential: with two in flight at once the tap
// and the server can see them in different orders, and a body would be paired with another
// request's exchange. A run with overlapping requests therefore fails the test here; a
// concurrent run needs a pairing that does not depend on order. Within a sequential run the
// pairing is also checked against the body size the server measured; a mismatch fails the
// test instead of pairing wrongly.
func (w *wire) requests(t *testing.T) []request {
	t.Helper()
	if err := w.pairingError(); err != nil {
		t.Fatal(err)
	}
	ex := w.exchanges()
	w.mu.Lock()
	bodies := append([][]byte(nil), w.bodies...)
	sessions := append([]string(nil), w.sessions...)
	w.mu.Unlock()
	if len(ex) != len(bodies) {
		t.Fatalf("the server saw %d requests and the tap %d", len(ex), len(bodies))
	}
	out := make([]request, len(ex))
	for i := range ex {
		if ex[i].BodyBytes != len(bodies[i]) {
			t.Fatalf("request %d: the server measured %d bytes and the tap kept %d", i, ex[i].BodyBytes, len(bodies[i]))
		}
		out[i] = request{Exchange: ex[i], Body: bodies[i], Session: sessions[i]}
	}
	return out
}

// ---- the adapters

// adapter is one way ARTEX reaches a model: a provider format and streaming on
// or off.
type adapter struct {
	provider string // agent.ConfigFrom's provider: "ollama" or "anthropic"
	dialect  string // llmreplay dialect it speaks
	stream   bool
}

func (a adapter) String() string {
	mode := "complete"
	if a.stream {
		mode = "stream"
	}
	return a.provider + "-" + mode
}

var (
	ollamaStream      = adapter{"ollama", "openai-chat", true}
	ollamaComplete    = adapter{"ollama", "openai-chat", false}
	anthropicStream   = adapter{"anthropic", "anthropic-messages", true}
	anthropicComplete = adapter{"anthropic", "anthropic-messages", false}
	allAdapters       = []adapter{ollamaStream, ollamaComplete, anthropicStream, anthropicComplete}
)

// Retry settings of a provider. Fault scenarios use 1 ms intervals with the
// default attempt counts; the cross-check switches the SDK retries off.
var (
	fastRetry = agent.RetryConfig{ConnectInterval: time.Millisecond, EmptyInterval: time.Millisecond}
	noRetry   = agent.RetryConfig{ConnectAttempts: -1, EmptyAttempts: -1}
)

func providerConfig(a adapter, w *wire, retry agent.RetryConfig) agent.Config {
	cfg := agent.ConfigFrom(a.provider, modelName, w.url(), "replay-dummy-key", "")
	cfg.Stream = a.stream
	cfg.SessionHeaderKey = llmreplay.DefaultSessionHeader
	cfg.Retry = retry
	cfg.ContextWindowK = contextWindowK
	return cfg
}

// ---- the rig: process isolation, a database, real agents

// rig is what one test runs real code on.
type rig struct {
	t   *testing.T
	d   *db.DB
	dir string // {{WORKDIR}}, HOME and the working directory of the test
}

// newRig isolates the process and returns the rig. The tool isolation of the
// product is not active under go test, so a scripted call would run with the
// rights of the test process: the working directory and HOME are therefore a
// temporary directory, and fixtures only ever name paths below it.
func newRig(t *testing.T) *rig {
	t.Helper()
	if sharedDB == nil {
		t.Skip("no database configured (set ARTEX_PG_DSN)")
	}
	if err := ripgrepGuardSet(); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Chdir(dir)
	return &rig{t: t, d: sharedDB, dir: dir}
}

func (r *rig) placeholders() map[string]string { return map[string]string{"WORKDIR": r.dir} }

// recorder builds the provider the way the server does (agent.Config.NewProvider)
// and wraps it with the usage ledger. Bodies are not recorded.
func (r *rig) recorder(cfg agent.Config) *llmrec.Recorder {
	r.t.Helper()
	prov, err := cfg.NewProvider()
	if err != nil {
		r.t.Fatalf("NewProvider: %v", err)
	}
	return llmrec.Wrap(prov, r.d, cfg.Model, "replay", cfg.ThinkingType, cfg.ReasoningEffort, func() bool { return false }).ForProvider(cfg.Provider())
}

const (
	maxTurns       = 6
	contextWindowK = 200
)

func (r *rig) worker(cfg agent.Config) *agent.Worker { return r.workerAt(cfg, r.dir) }

// workerAt is a worker whose data directory is dir.
func (r *rig) workerAt(cfg agent.Config, dir string) *agent.Worker {
	r.t.Helper()
	w := agent.NewWorker(r.recorder(cfg), cfg.Model, dir, nil, cfg.CompactionWindow(), maxTurns)
	w.SetNonStreaming(func() bool { return !cfg.Stream })
	return w
}

func (r *rig) planner(cfg agent.Config) *agent.Planner {
	r.t.Helper()
	p := agent.NewPlanner(r.recorder(cfg), cfg.Model, r.dir, nil, cfg.CompactionWindow(), maxTurns)
	p.SetNonStreaming(func() bool { return !cfg.Stream })
	return p
}

// graph is a seeded task with one intent for the worker to take.
type graph struct {
	task   *db.Task
	ts     *db.ExplorationStore
	intent *db.Node
}

// newGraph creates a task (and removes it, and its ledger rows, when the test
// ends) with one open intent whose summary is the given text.
func (r *rig) newGraph(goal, intentSummary string) *graph {
	r.t.Helper()
	task, err := r.d.CreateTaskWithOptions("replay task", goal, db.TaskCreateOptions{})
	if err != nil {
		r.t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	r.t.Cleanup(func() {
		if _, err := r.d.Exec(`DELETE FROM llm_usage WHERE task_id = $1`, strconv.FormatInt(task.ID, 10)); err != nil {
			r.t.Errorf("remove the usage rows: %v", err)
		}
		if err := r.d.DeleteTask(task.ID); err != nil {
			r.t.Errorf("remove the task: %v", err)
		}
	})
	ts := r.d.Exploration(task.ExplorationID)
	id, err := ts.AddIntent(map[string]any{"summary": intentSummary}, 1, nil, "fixture")
	if err != nil {
		r.t.Fatalf("AddIntent: %v", err)
	}
	intent, err := ts.GetNode(id)
	if err != nil {
		r.t.Fatalf("GetNode: %v", err)
	}
	return &graph{task: task, ts: ts, intent: intent}
}

// outcome is what a worker run returned and the activity it emitted.
type outcome struct {
	reason     string
	writes     agent.WriteCounts
	err        error
	activities []db.Activity
	took       time.Duration
}

// runWorker runs one worker intent. The usage rows of the run carry the task
// id, as they do under the server.
func (r *rig) runWorker(w *agent.Worker, g *graph) outcome {
	return r.runWorkerWithin(w, g, 90*time.Second)
}

// runWorkerWithin is runWorker with its own time limit.
func (r *rig) runWorkerWithin(w *agent.Worker, g *graph, limit time.Duration) outcome {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(llmrec.WithTaskID(r.t.Context(), strconv.FormatInt(g.task.ID, 10)), limit)
	defer cancel()
	var mu sync.Mutex
	var acts []db.Activity
	emit := func(a db.Activity) {
		mu.Lock()
		acts = append(acts, a)
		mu.Unlock()
	}
	start := time.Now()
	reason, writes, err := w.Execute(ctx, "replay-worker", g.task.ID, r.d.Assets(), g.ts, g.intent, nil, emit, nil, nil)
	mu.Lock()
	defer mu.Unlock()
	return outcome{reason: fmt.Sprint(reason), writes: writes, err: err, activities: acts, took: time.Since(start)}
}

// runPlanner runs one planner round on the graph.
func (r *rig) runPlanner(p *agent.Planner, g *graph, goal string) (met bool, reason string, err error) {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(llmrec.WithTaskID(r.t.Context(), strconv.FormatInt(g.task.ID, 10)), 90*time.Second)
	defer cancel()
	return p.Plan(ctx, g.task.ID, r.d.Assets(), g.ts, goal, nil, nil)
}

// usageRow is one llm_usage row, the columns the cross-checks read.
type usageRow struct {
	Worker                                                           string
	IntentID                                                         int64
	Attempt                                                          int
	Purpose, Status, Reason, Provider                                string
	Input, Output, CacheRead, CacheWrite                             int
	RequestBytes, SystemBytes, MessageBytes, SchemaBytes, ToolRBytes int
}

func (r *rig) usageRows(g *graph) []usageRow {
	r.t.Helper()
	rows, err := r.d.Query(`SELECT COALESCE(worker,''), intent_id, attempt, purpose, status, reason, provider,
 input_tokens, output_tokens, cache_read, cache_write,
 request_bytes, system_bytes, message_bytes, tool_schema_bytes, tool_result_bytes
 FROM llm_usage WHERE task_id = $1 ORDER BY id`, strconv.FormatInt(g.task.ID, 10))
	if err != nil {
		r.t.Fatalf("read the usage rows: %v", err)
	}
	defer rows.Close()
	var out []usageRow
	for rows.Next() {
		var u usageRow
		var status *string
		if err := rows.Scan(&u.Worker, &u.IntentID, &u.Attempt, &u.Purpose, &status, &u.Reason, &u.Provider,
			&u.Input, &u.Output, &u.CacheRead, &u.CacheWrite,
			&u.RequestBytes, &u.SystemBytes, &u.MessageBytes, &u.SchemaBytes, &u.ToolRBytes); err != nil {
			r.t.Fatalf("scan a usage row: %v", err)
		}
		if status != nil {
			u.Status = *status
		}
		out = append(out, u)
	}
	if err := rows.Err(); err != nil {
		r.t.Fatalf("read the usage rows: %v", err)
	}
	return out
}

// ---- normalisation

// A normaliser rewrites the values of a request that change from run to run
// and mean nothing: the date in the SDK's reminder, the "Now" of a prompt, the
// absolute directories of the run, the nonce of a data envelope, the nonce of a
// tool-output boundary, the epoch id of a planner snapshot, lab ports and the
// ids of sessions. Two requests that mean the same then read the same, and a
// real change (one word of a prompt, one tool description) still shows.
type normaliser struct {
	dirs     []string // absolute directories, replaced by {{WORKDIR}} (no path guessing)
	labs     []string // loopback lab addresses, replaced by {{LAB_A}}, {{LAB_B}}, ...
	sessions []string // session ids, replaced by {{SESSION_1}}, {{SESSION_2}}, ...
}

var (
	reDateReminder   = regexp.MustCompile(`(Today's date is )\d{4}-\d{2}-\d{2}`)
	reNow            = regexp.MustCompile(`\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?: [A-Z]{2,5}| [+-]\d{4})?`)
	reEnvelopeNonce  = regexp.MustCompile(`(nonce(?:=| is ))[0-9a-f]{32}`)
	reBoundaryNonce  = regexp.MustCompile(`(UNTRUSTED_OUTPUT )[0-9a-f]{16}`)
	reEpochUUID      = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	normalisedMarker = "<normalised>"
)

func (n normaliser) apply(body []byte) []byte {
	s := string(body)
	dirs := append([]string(nil), n.dirs...)
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if d != "" {
			s = strings.ReplaceAll(s, d, "{{WORKDIR}}")
		}
	}
	for i, lab := range n.labs {
		if lab != "" {
			s = strings.ReplaceAll(s, lab, "{{LAB_"+string(rune('A'+i))+"}}")
		}
	}
	for i, id := range n.sessions {
		if id != "" {
			s = strings.ReplaceAll(s, id, "{{SESSION_"+strconv.Itoa(i+1)+"}}")
		}
	}
	s = reDateReminder.ReplaceAllString(s, "${1}"+normalisedMarker)
	s = reNow.ReplaceAllString(s, normalisedMarker)
	s = reEnvelopeNonce.ReplaceAllString(s, "${1}"+normalisedMarker)
	s = reBoundaryNonce.ReplaceAllString(s, "${1}"+normalisedMarker)
	s = reEpochUUID.ReplaceAllString(s, normalisedMarker)
	return []byte(s)
}

func (n normaliser) digest(body []byte) string {
	h := sha256.Sum256(n.apply(body))
	return hex.EncodeToString(h[:])
}

func rawDigest(body []byte) string {
	h := sha256.Sum256(body)
	return hex.EncodeToString(h[:])
}

// ---- scripted turn through the real adapters

// scriptedTurn is a worker lane with thinking, text and two tool calls in its
// first answer and a final text in its second.
func scriptedTurn(a adapter, g *graph, usageMode string, usage0, usage1 string) string {
	record := fmt.Sprintf(`{"summary":"fixture fact one","detail":"written by the scripted turn","confidence":"observed","source":"tool_output","intent_id":%d}`, g.intent.ID)
	// A recording stores thinking as a length only; the other fixtures write it out.
	thinking := `"thinking":"scripted thinking"`
	if usageMode == "recorded" {
		thinking = `"thinking_bytes":17`
	}
	first := `{"respond":{` + thinking + `,"text":"looking at the intent","tool_calls":[` +
		call("node_detail", fmt.Sprintf(`{"id":%d}`, g.intent.ID)) + `,` + call("record_fact", record) + `],"stop":"tool_use"}` + usageField(usage0) + `}`
	return fixtureDoc("scripted-turn", jsonOf(a.dialect), usageMode, []string{"node_detail", "record_fact"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn", first, textStep("all done", usage1)))
}

func TestScriptedTurnThroughTheRealAdapters(t *testing.T) {
	for _, a := range allAdapters {
		t.Run(a.String(), func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("scripted turn goal", markerAlpha+" probe")
			w := startWire(t, scriptedTurn(a, g, "scripted", `{"input":1200,"output":40}`, `{"input":1500,"output":8}`), r.placeholders())
			out := r.runWorker(r.worker(providerConfig(a, w, noRetry)), g)
			if out.err != nil || out.reason != "completed" {
				t.Fatalf("worker run: reason %q, error %v", out.reason, out.err)
			}
			if out.writes.Facts != 1 {
				t.Fatalf("the scripted record_fact wrote %d facts, want 1", out.writes.Facts)
			}
			var sawThinking, sawText, sawResult bool
			var tools []string
			for _, act := range out.activities {
				switch {
				case act.Kind == "thinking" && act.Summary == "scripted thinking":
					sawThinking = true
				case act.Kind == "text" && act.Summary == "looking at the intent":
					sawText = true
				case act.Kind == "tool_use":
					tools = append(tools, act.Tool)
				case act.Kind == "tool_result" && strings.HasPrefix(act.Summary, "Error"):
					t.Errorf("the tool %s failed: %.80s", act.Tool, act.Summary)
				case act.Kind == "result" && act.Summary == "all done":
					sawResult = true
				}
			}
			if !sawThinking || !sawText || !sawResult || strings.Join(tools, ",") != "node_detail,record_fact" {
				t.Errorf("thinking %v, text %v, final text %v, tool executions %v", sawThinking, sawText, sawResult, tools)
			}
			var facts int
			if err := r.d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact' AND payload::jsonb->>'summary'='fixture fact one'`, g.task.ExplorationID).Scan(&facts); err != nil {
				t.Fatal(err)
			}
			if facts != 1 {
				t.Errorf("%d stored facts carry the scripted summary, want 1", facts)
			}
			reqs := w.requests(t)
			if len(reqs) != 2 || reqs[0].Step != 0 || reqs[1].Step != 1 {
				t.Fatalf("wire requests: %d (steps %d, %d)", len(reqs), reqs[0].Step, reqs[len(reqs)-1].Step)
			}
			for i, rq := range reqs {
				if rq.Lane != "worker-alpha" || rq.Stream != a.stream || rq.Dialect != a.dialect || rq.Model != modelName {
					t.Errorf("request %d: lane %q stream %v dialect %q model %q", i, rq.Lane, rq.Stream, rq.Dialect, rq.Model)
				}
				if a.dialect == "openai-chat" && rq.IncludeUsage != a.stream {
					t.Errorf("request %d: include_usage %v with stream %v", i, rq.IncludeUsage, a.stream)
				}
				if want := fmt.Sprintf("exp%d-worker-i%d", g.task.ExplorationID, g.intent.ID); rq.Session != want {
					t.Errorf("request %d: session %q, want %q", i, rq.Session, want)
				}
			}
			if reqs[0].Sections.ToolResults != 0 || reqs[1].Sections.ToolResults == 0 {
				t.Errorf("tool results on the wire: %d then %d bytes; the second request must carry both results", reqs[0].Sections.ToolResults, reqs[1].Sections.ToolResults)
			}
		})
	}
}

// The harness gives a run one temporary directory for {{WORKDIR}}, HOME and the
// working directory, and a scripted file write lands in it.
func TestHarnessKeepsFileToolsInTheTemporaryDirectory(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("file tool goal", markerAlpha+" probe")
	doc := fixtureDoc("file-tool", jsonOf("openai-chat"), "scripted", []string{"Write"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn",
			toolStep("", call("Write", `{"file_path":"{{WORKDIR}}/note.txt","content":"written by the script"}`)),
			textStep("done", "")))
	w := startWire(t, doc, r.placeholders())
	if out := r.runWorker(r.worker(providerConfig(ollamaComplete, w, noRetry)), g); out.err != nil || out.reason != "completed" {
		t.Fatalf("worker run: reason %q, error %v", out.reason, out.err)
	}
	got, err := os.ReadFile(filepath.Join(r.dir, "note.txt"))
	if err != nil || string(got) != "written by the script" {
		t.Fatalf("the scripted write did not land in the temporary directory: %q, %v", got, err)
	}
	if wd, err := os.Getwd(); err != nil || wd != r.dir {
		t.Errorf("working directory %q (%v), want %q", wd, err, r.dir)
	}
	if home := os.Getenv("HOME"); home != r.dir {
		t.Errorf("HOME %q, want %q", home, r.dir)
	}
}

// ---- faults through the real adapters

// expect is what a fault must do to a worker run: how many requests reach the
// wire, and whether the run fails.
type expect struct {
	wire   int
	failed bool
}

type faultCase struct {
	name  string
	fault string
	retry agent.RetryConfig
	want  func(a adapter) expect
	// errHas are texts the error must contain; quota says whether the error must
	// read as an exhausted quota (the text that makes the server leave a profile).
	errHas []string
	quota  bool
}

func same(wire int, failed bool) func(adapter) expect {
	return func(adapter) expect { return expect{wire, failed} }
}

func status(code int, body string) string {
	return fmt.Sprintf(`{"kind":"http_status","status":%d,"body":%s}`, code, jsonStr(body))
}

// faultCases are the rows of the fault table of the plan, checked here against
// the real adapters. A run's fault steps outnumber any retry count, so a request
// beyond the table finds the lane exhausted and fails the test.
func faultCases() []faultCase {
	var out []faultCase
	for _, code := range []int{408, 429, 500, 502, 503, 504} {
		out = append(out, faultCase{name: fmt.Sprintf("http %d is retried three times", code), fault: status(code, "transient"), retry: fastRetry, want: same(4, true)})
	}
	for _, code := range []int{400, 401, 404, 501, 529} {
		out = append(out, faultCase{name: fmt.Sprintf("http %d is not retried", code), fault: status(code, "refused"), retry: fastRetry, want: same(1, true)})
	}
	out = append(out,
		faultCase{name: "connection reset is retried three times", fault: `{"kind":"reset"}`, retry: fastRetry, want: same(4, true)},
		faultCase{name: "two configured retries", fault: status(503, "transient"), retry: agent.RetryConfig{ConnectAttempts: 2, ConnectInterval: time.Millisecond}, want: same(3, true)},
		faultCase{name: "retries switched off", fault: status(503, "transient"), retry: noRetry, want: same(1, true)},
		faultCase{name: "quota text on a 429 is not retried and reads as quota", fault: status(429, "You exceeded your current quota, please check your plan and billing details"),
			retry: fastRetry, want: same(1, true), errHas: []string{"status 402", "exceeded your current quota"}, quota: true},
		faultCase{name: "a stream cut after output is not retried", fault: `{"kind":"truncate_stream","after_events":1}`, retry: fastRetry, want: same(1, true), errHas: []string{"unexpected EOF"}},
		faultCase{name: "an empty answer is re-requested by the chat adapter only", fault: `{"kind":"empty"}`, retry: fastRetry,
			want: func(a adapter) expect {
				if a.dialect == "openai-chat" {
					return expect{3, false}
				}
				return expect{1, false}
			}},
		faultCase{name: "one configured empty-answer retry", fault: `{"kind":"empty"}`, retry: agent.RetryConfig{EmptyAttempts: 1, EmptyInterval: time.Millisecond},
			want: func(a adapter) expect {
				if a.dialect == "openai-chat" {
					return expect{2, false}
				}
				return expect{1, false}
			}},
		faultCase{name: "empty-answer retries switched off", fault: `{"kind":"empty"}`, retry: noRetry, want: same(1, false)},
		// A malformed frame in a stream is skipped without a word; the stream then
		// holds nothing, which the chat adapter takes for an empty answer and asks
		// again. Both adapters complete without an error (a silent failure for the
		// backlog; Phase E does not change it). A malformed body without a stream
		// is an error.
		faultCase{name: "a malformed answer", fault: `{"kind":"malformed"}`, retry: fastRetry,
			want: func(a adapter) expect {
				switch {
				case !a.stream:
					return expect{1, true}
				case a.dialect == "openai-chat":
					return expect{3, false}
				}
				return expect{1, false}
			}},
	)
	return out
}

func TestFaultTableThroughTheRealAdapters(t *testing.T) {
	for _, fc := range faultCases() {
		for _, a := range allAdapters {
			t.Run(fc.name+"/"+a.String(), func(t *testing.T) {
				r := newRig(t)
				g := r.newGraph("fault goal", markerAlpha+" probe")
				steps := make([]string, 6)
				for i := range steps {
					steps[i] = faultStep(fc.fault)
				}
				doc := fixtureDoc("fault", jsonOf(a.dialect), "scripted", []string{"node_detail"},
					laneDoc("worker-alpha", workerMatch(markerAlpha), false, "fail", steps...))
				w := startWire(t, doc, r.placeholders())
				out := r.runWorker(r.worker(providerConfig(a, w, fc.retry)), g)
				want := fc.want(a)
				if got := len(w.exchanges()); got != want.wire {
					t.Errorf("%d requests reached the wire, want %d (error %v)", got, want.wire, out.err)
				}
				if failed := out.err != nil; failed != want.failed {
					t.Errorf("run failed = %v (reason %q, error %v), want failed = %v", failed, out.reason, out.err, want.failed)
				}
				for _, text := range fc.errHas {
					if out.err == nil || !strings.Contains(out.err.Error(), text) {
						t.Errorf("the error %v does not contain %q", out.err, text)
					}
				}
				if out.err != nil {
					if got := agent.IsQuotaExhaustedMessage(out.err.Error()); got != fc.quota {
						t.Errorf("IsQuotaExhaustedMessage = %v, want %v, for %q", got, fc.quota, out.err)
					}
				}
			})
		}
	}
}

// A plain rate limit is retried and, once the retries are used up, does not
// read as an exhausted quota: it must not make the server leave the profile.
func TestPlainRateLimitDoesNotReadAsQuota(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("rate limit goal", markerAlpha+" probe")
	steps := make([]string, 6)
	for i := range steps {
		steps[i] = faultStep(`{"kind":"http_status","status":429,"retry_after_s":0,"body":"rate limit"}`)
	}
	doc := fixtureDoc("rate-limit", jsonOf("openai-chat"), "scripted", []string{"node_detail"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), false, "fail", steps...))
	w := startWire(t, doc, r.placeholders())
	out := r.runWorker(r.worker(providerConfig(ollamaComplete, w, fastRetry)), g)
	if out.err == nil || agent.IsQuotaExhaustedMessage(out.err.Error()) {
		t.Fatalf("a plain 429 must end the run with an error that is not a quota error: %v", out.err)
	}
	if n := len(w.exchanges()); n != 4 {
		t.Fatalf("%d requests, want 4", n)
	}
}

// A stall holds the answer; the run ends at its own time limit, long before the
// stall would, and a cancelled call is never retried.
func TestStallEndsAtTheConfiguredTimeout(t *testing.T) {
	for _, a := range allAdapters {
		t.Run(a.String(), func(t *testing.T) {
			r := newRig(t)
			g := r.newGraph("stall goal", markerAlpha+" probe")
			steps := []string{faultStep(`{"kind":"stall","ms":4000}`), faultStep(`{"kind":"stall","ms":4000}`)}
			doc := fixtureDoc("stall", jsonOf(a.dialect), "scripted", []string{"node_detail"},
				laneDoc("worker-alpha", workerMatch(markerAlpha), false, "fail", steps...))
			w := startWire(t, doc, r.placeholders())
			out := r.runWorkerWithin(r.worker(providerConfig(a, w, fastRetry)), g, 400*time.Millisecond)
			if out.err == nil {
				t.Fatalf("a stalled call ended without an error (reason %q)", out.reason)
			}
			if !errors.Is(out.err, context.DeadlineExceeded) {
				t.Errorf("error %v is not the deadline", out.err)
			}
			if out.took > 2500*time.Millisecond {
				t.Errorf("the run took %v; it must end at its 400 ms limit, not at the 4 s stall", out.took)
			}
			if n := len(w.exchanges()); n != 1 {
				t.Errorf("%d requests reached the wire, want 1: a cancelled call is not retried", n)
			}
		})
	}
}

// ---- guards of the normaliser

// capturedWorkerRequests runs the scripted turn once on a graph, in the given
// data directory, and returns the two requests it sent. The tool result in the
// second request carries a tool-output boundary.
func capturedWorkerRequests(t *testing.T, r *rig, g *graph, dir string) []request {
	t.Helper()
	a := ollamaComplete
	doc := fixtureDoc("normaliser", jsonOf(a.dialect), "scripted", []string{"node_detail"},
		laneDoc("worker-alpha", workerMatch(markerAlpha), true, "end_turn",
			toolStep("", call("node_detail", fmt.Sprintf(`{"id":%d}`, g.intent.ID))),
			textStep("done", "")))
	w := startWire(t, doc, r.placeholders())
	if out := r.runWorker(r.workerAt(providerConfig(a, w, noRetry), dir), g); out.err != nil {
		t.Fatalf("worker: %v", out.err)
	}
	reqs := w.requests(t)
	if len(reqs) != 2 {
		t.Fatalf("%d requests, want 2", len(reqs))
	}
	return reqs
}

// The same scenario in two different temporary directories reads the same once
// the normaliser has done its work, and does not before.
func TestNormaliserSameScenarioInDifferentDirectoriesGivesEqualDigests(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("normaliser goal", markerAlpha+" probe")
	dirA, dirB := t.TempDir(), t.TempDir()
	a := capturedWorkerRequests(t, r, g, dirA)
	b := capturedWorkerRequests(t, r, g, dirB)
	for i := range a {
		if rawDigest(a[i].Body) == rawDigest(b[i].Body) {
			t.Errorf("request %d: the two runs are byte-identical, so the test shows nothing about the normaliser", i)
		}
		na, nb := normaliser{dirs: []string{dirA}}, normaliser{dirs: []string{dirB}}
		if da, db := na.digest(a[i].Body), nb.digest(b[i].Body); da != db {
			t.Errorf("request %d: digests differ after normalisation (%.12s, %.12s)", i, da, db)
		}
	}
}

// A captured request whose date, nonces and ids are rewritten to other values
// has the same digest; every value the test rewrites was present.
func TestNormaliserIgnoresTheValuesItIsMeantToIgnore(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("normaliser goal", markerAlpha+" probe")
	reqs := capturedWorkerRequests(t, r, g, r.dir)
	n := normaliser{dirs: []string{r.dir}}
	body := string(reqs[1].Body)

	rewrite := func(re *regexp.Regexp, fill func(m string) string) string {
		found := re.FindAllString(body, -1)
		if len(found) == 0 {
			t.Fatalf("the captured request holds nothing for %s: nothing to rewrite", re)
		}
		out := body
		for _, m := range found {
			out = strings.ReplaceAll(out, m, fill(m))
		}
		return out
	}
	other := func(m string) string {
		// Same shape, other value: every hex digit moves on by one.
		b := []byte(m)
		for i, c := range b {
			switch {
			case c >= '0' && c < '9' || c >= 'a' && c < 'f':
				b[i] = c + 1
			case c == '9':
				b[i] = 'a'
			case c == 'f':
				b[i] = '0'
			}
		}
		return string(b)
	}
	for name, mutated := range map[string]string{
		"date reminder":  rewrite(reDateReminder, func(m string) string { return strings.TrimSuffix(m, m[len(m)-10:]) + "2001-02-03" }),
		"envelope nonce": rewrite(regexp.MustCompile(`nonce(?:=| is )[0-9a-f]{32}`), func(m string) string { return m[:len(m)-32] + other(m[len(m)-32:]) }),
		"boundary nonce": rewrite(regexp.MustCompile(`UNTRUSTED_OUTPUT [0-9a-f]{16}`), func(m string) string { return m[:len(m)-16] + other(m[len(m)-16:]) }),
	} {
		if mutated == body {
			t.Errorf("%s: the rewrite changed nothing", name)
		}
		if n.digest([]byte(mutated)) != n.digest([]byte(body)) {
			t.Errorf("%s: the digest moved with the rewritten value", name)
		}
	}

	// Values the captured request does not hold: the "Now" of a prompt, an epoch
	// id, a lab address and a session id, in a synthetic document.
	doc := func(now, epoch, lab, session string) []byte {
		return []byte(fmt.Sprintf(`{"system":"Now: %s","epoch":"%s","url":"http://%s/index","session":"%s"}`, now, epoch, lab, session))
	}
	ref := normaliser{labs: []string{"127.0.0.1:41001"}, sessions: []string{"exp7-worker-i9"}}.digest(doc("2026-11-26 03:04:05 UTC", "0f8fad5b-d9cb-469f-a165-70867728950e", "127.0.0.1:41001", "exp7-worker-i9"))
	got := normaliser{labs: []string{"127.0.0.1:52002"}, sessions: []string{"exp8-worker-i10"}}.digest(doc("2031-01-02 23:59:58 CET", "123e4567-e89b-12d3-a456-426614174000", "127.0.0.1:52002", "exp8-worker-i10"))
	if got != ref {
		t.Error("the synthetic document's digest moved with its now, epoch id, lab address or session id")
	}
}

// A real change of one character in a prompt or in a tool description changes
// the digest: the normaliser hides run-dependent values only.
func TestNormaliserStillSeesARealChange(t *testing.T) {
	r := newRig(t)
	g := r.newGraph("normaliser goal", markerAlpha+" probe")
	reqs := capturedWorkerRequests(t, r, g, r.dir)
	n := normaliser{dirs: []string{r.dir}}
	body := string(reqs[0].Body)
	ref := n.digest(reqs[0].Body)
	for name, change := range map[string][2]string{
		"one letter of the prompt":         {"Start executing the intent above", "Start executing the intent abovf"},
		"one letter of a tool description": {"View an intent (work)'s", "View an intent (work)'S"},
	} {
		if strings.Count(body, change[0]) != 1 {
			t.Fatalf("%s: the captured request holds the original text %d times, want once", name, strings.Count(body, change[0]))
		}
		mutated := strings.Replace(body, change[0], change[1], 1)
		if len(mutated) != len(body) {
			t.Fatalf("%s: the change must keep the length", name)
		}
		if n.digest([]byte(mutated)) == ref {
			t.Errorf("%s: the digest did not move", name)
		}
	}
}
