package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/harness"
)

// External-driver lane (driver: "external", POST /api/tasks/{id}/driver/call)
// over the real mux, the real auth, the task's real guard and a stub sandbox
// runner. Nothing here reaches a network target: every call either stops in
// the guard or runs in the stub runner.

// countingSandbox records Health calls: an external task must never start
// the engine, whose first step is a runner health check.
type countingSandbox struct {
	*stubSandboxClient
	health atomic.Int64
}

func (c *countingSandbox) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	c.health.Add(1)
	return c.stubSandboxClient.Health(ctx)
}

type driverFixture struct {
	*gateServer
	runner *countingSandbox
	tokens map[string]string  // task id -> driver token from its create answer
	stop   context.CancelFunc // ends the server's service context
	// cleaned is set once a held call that was cancelled finished its cleanup.
	cleaned atomic.Bool
}

func newDriverFixture(t *testing.T) *driverFixture {
	t.Helper()
	g := newGateServer(t)
	runner := &countingSandbox{stubSandboxClient: &stubSandboxClient{
		health:   sandbox.HealthResponse{OK: true, Docker: true},
		execResp: sandbox.ExecResponse{Stdout: "driver-ok\n", ExitCode: 0},
	}}
	g.s.sandboxMode, g.s.sandboxClient = sandbox.ModeRequired, runner
	g.s.engine.SetSandbox(runner, sandbox.ModeRequired, t.TempDir())
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	return &driverFixture{gateServer: g, runner: runner, tokens: map[string]string{}, stop: liveContext(t, g)}
}

// liveContext gives g a service context that has not ended, and returns the
// function that ends it. newGateServer's has, which keeps its background work
// off, but the lane runs only while the server does. The workers that read the
// context have to be gone before it is replaced.
func liveContext(t *testing.T, g *gateServer) context.CancelFunc {
	t.Helper()
	g.s.archiveWG.Wait()
	<-g.s.side.done
	ctx, stop := context.WithCancel(context.WithoutCancel(g.s.ctx))
	t.Cleanup(stop)
	g.s.ctx = ctx
	return stop
}

// doWith sends an authenticated request with extra headers.
func (f *driverFixture) doWith(t *testing.T, method, path, body string, header map[string]string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+f.token)
	for k, v := range header {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	f.s.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func (f *driverFixture) execs() int {
	f.runner.mu.Lock()
	defer f.runner.mu.Unlock()
	return len(f.runner.execs)
}

// createExternal creates an external-driver task through the API with the
// extra request fields given, and returns its id and the response body.
func (f *driverFixture) createExternal(t *testing.T, extra string) (string, map[string]any) {
	t.Helper()
	code, body := f.do(t, "POST", "/api/tasks", `{"description":"external driver","goal":"`+gateTestGoal+`","driver":"external"`+extra+`}`)
	id, _ := body["id"].(string)
	token, _ := body["driver_token"].(string)
	if code != 201 || id == "" || !strings.HasPrefix(token, driverTokenPrefix) {
		t.Fatalf("create external task: %d %v", code, body)
	}
	f.cleanupTask(t, id)
	f.tokens[id] = token
	return id, body
}

// call makes a driver call on task id with that task's driver token.
func (f *driverFixture) call(t *testing.T, id, tool, input string, approvalID int64) (int, map[string]any) {
	t.Helper()
	return f.callWithToken(t, id, f.tokens[id], tool, input, approvalID)
}

func (f *driverFixture) callWithToken(t *testing.T, id, token, tool, input string, approvalID int64) (int, map[string]any) {
	t.Helper()
	body := fmt.Sprintf(`{"tool":%q,"input":%s`, tool, input)
	if approvalID > 0 {
		body += fmt.Sprintf(`,"approval_id":%d`, approvalID)
	}
	return f.doWith(t, "POST", "/api/tasks/"+id+"/driver/call", body+"}", map[string]string{driverTokenHeader: token})
}

func pendingOf(t *testing.T, body map[string]any, kind string) int64 {
	t.Helper()
	id, _ := body["pending_id"].(float64)
	if body["status"] != "pending" || body["pending_kind"] != kind || id <= 0 {
		t.Fatalf("want pending %s, got %v", kind, body)
	}
	return int64(id)
}

func (f *driverFixture) interceptRule(t *testing.T, action, pattern string) {
	t.Helper()
	rule, err := f.m.pg.CreateInterceptRule("external driver "+action+" "+pattern, "tool_input", "string", pattern, action, "driver fixture "+action, 1000000, true, false, 0, "deny")
	if err != nil {
		t.Fatal(err)
	}
	f.m.interceptor.Invalidate()
	t.Cleanup(func() {
		_, _ = f.m.pg.Exec(`DELETE FROM intercept_rules WHERE id=$1`, rule.ID)
		f.m.interceptor.Invalidate()
	})
}

func sentinel(name string) string {
	return fmt.Sprintf("driver-%s-%d", name, time.Now().UnixNano())
}

// Creation forces turbo off and the gate on whatever the request says, stores
// the driver, and starts nothing: no engine (no runner health check), no goal
// decomposition, no main agent.
func TestExternalDriverCreateForcesTurboOffAndGateOn(t *testing.T) {
	f := newDriverFixture(t)
	id, body := f.createExternal(t, `,"turbo":true,"target_gate":false`)
	if body["turbo"] != false || body["target_gate"] != true || body["driver"] != "external" {
		t.Fatalf("create: %v, want turbo false, target_gate true, driver external", body)
	}
	task, ok := f.m.Task(id)
	if !ok || task.Driver != db.DriverExternal || task.turbo.Load() || !task.targetGate.Load() {
		t.Fatalf("task in memory: ok=%v %+v", ok, task)
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	stored, err := f.m.pg.GetTask(n)
	if err != nil || stored == nil || stored.Driver != db.DriverExternal || stored.Turbo || !stored.TargetGate {
		t.Fatalf("stored %+v, %v", stored, err)
	}

	before := f.runner.health.Load()
	f.s.engine.Run(context.Background(), task)
	f.s.startTaskEngine(task)
	if got := f.runner.health.Load(); got != before {
		t.Fatalf("Run/startTaskEngine reached the runner (%d health checks): an engine started", got-before)
	}
	var rounds int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND kind='round'`, task.ExpID).Scan(&rounds); err != nil || rounds != 0 {
		t.Fatalf("planner rounds: %d, %v", rounds, err)
	}
	if _, _, err := f.s.startTaskChat(task, taskChatTurn{Message: "hello"}); err != errTaskChatExternalDriver {
		t.Fatalf("main-agent chat: %v, want errTaskChatExternalDriver", err)
	}

	// The lock holds afterwards too.
	path := "/api/tasks/" + id
	if code, body := f.do(t, "PATCH", path, `{"turbo":true}`); code != 409 {
		t.Fatalf("PATCH turbo on: %d %v, want 409", code, body)
	}
	if code, body := f.do(t, "PATCH", path, `{"target_gate":false}`); code != 409 {
		t.Fatalf("PATCH gate off: %d %v, want 409", code, body)
	}
	if code, body := f.do(t, "PATCH", path, `{"name":"renamed","turbo":false,"target_gate":true}`); code != 200 || body["name"] != "renamed" {
		t.Fatalf("PATCH name: %d %v", code, body)
	}
	if stored, _ := f.m.pg.GetTask(n); stored == nil || stored.Turbo || !stored.TargetGate {
		t.Fatalf("after patches: %+v", stored)
	}

	for _, tc := range []struct{ extra, want string }{
		{`,"seed_first_intent":true`, "seed_first_intent"},
		{`,"timeout_seconds":60`, "timeout_seconds"},
	} {
		code, body := f.do(t, "POST", "/api/tasks", `{"description":"external driver","goal":"`+gateTestGoal+`","driver":"external"`+tc.extra+`}`)
		if code != 400 || !strings.Contains(fmt.Sprint(body["error"]), tc.want) {
			t.Fatalf("create with %s: %d %v", tc.extra, code, body)
		}
	}
	if code, body := f.do(t, "POST", "/api/tasks", `{"description":"bad driver","goal":"`+gateTestGoal+`","driver":"model"}`); code != 400 {
		t.Fatalf("create with driver model: %d %v", code, body)
	}
}

// Without the container sandbox the lane refuses to create and to run.
func TestExternalDriverNeedsSandbox(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	f.s.sandboxMode = sandbox.ModeOff
	if code, body := f.call(t, id, "Bash", `{"command":"echo hi"}`, 0); code != 503 {
		t.Fatalf("call without sandbox: %d %v", code, body)
	}
	if code, body := f.do(t, "POST", "/api/tasks", `{"description":"x","goal":"`+gateTestGoal+`","driver":"external"}`); code != 400 {
		t.Fatalf("create without sandbox: %d %v", code, body)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// A normal task is unchanged: turbo still defaults on, the gate off, no driver
// field, and the driver route refuses it.
func TestExternalDriverNormalTaskUnchanged(t *testing.T) {
	f := newDriverFixture(t)
	code, body := f.do(t, "POST", "/api/tasks", `{"description":"normal task","goal":"`+gateTestGoal+`"}`)
	id, _ := body["id"].(string)
	if code != 201 || id == "" {
		t.Fatalf("create: %d %v", code, body)
	}
	f.cleanupTask(t, id)
	if body["turbo"] != true || body["target_gate"] != false {
		t.Fatalf("normal task: %v, want turbo true and the gate off", body)
	}
	if _, has := body["driver"]; has {
		t.Fatalf("normal task carries a driver: %v", body)
	}
	if code, body := f.call(t, id, "Bash", `{"command":"echo hi"}`, 0); code != 409 {
		t.Fatalf("driver call on a normal task: %d %v", code, body)
	}
	if code, body := f.do(t, "PATCH", "/api/tasks/"+id, `{"turbo":false}`); code != 200 || body["turbo"] != false {
		t.Fatalf("PATCH turbo on a normal task: %d %v", code, body)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// An allowed call runs once in the task's sandbox and is recorded in the task
// activity under the lane's intent; tools outside the lane are refused.
func TestExternalDriverCallRunsInSandbox(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	code, body := f.call(t, id, "Bash", `{"command":"echo driver"}`, 0)
	if code != 200 || body["status"] != "done" || !strings.Contains(fmt.Sprint(body["output"]), "driver-ok") {
		t.Fatalf("call: %d %v", code, body)
	}
	f.runner.mu.Lock()
	execs := append([]sandbox.ExecRequest(nil), f.runner.execs...)
	f.runner.mu.Unlock()
	if len(execs) != 1 || strings.Join(execs[0].Argv, " ") != "bash -c echo driver" {
		t.Fatalf("runner execs: %+v", execs)
	}
	task, _ := f.m.Task(id)
	var uses, results int
	if err := f.m.pg.QueryRow(`SELECT count(*) FILTER (WHERE kind='tool_use'), count(*) FILTER (WHERE kind='tool_result')
		FROM activity WHERE exploration_id=$1 AND worker=$2 AND tool_use_id=$3`, task.ExpID, driverWorkerName, body["tool_use_id"]).Scan(&uses, &results); err != nil || uses != 1 || results != 1 {
		t.Fatalf("activity: uses=%d results=%d %v", uses, results, err)
	}
	// The rows have the shape captureRun gives a worker's call.
	var useSummary, resultDetail string
	if err := f.m.pg.QueryRow(`SELECT (SELECT summary FROM activity WHERE exploration_id=$1 AND tool_use_id=$2 AND kind='tool_use'),
		(SELECT detail FROM activity WHERE exploration_id=$1 AND tool_use_id=$2 AND kind='tool_result')`, task.ExpID, body["tool_use_id"]).Scan(&useSummary, &resultDetail); err != nil ||
		useSummary != `Bash {"command":"echo driver"}` || !strings.Contains(resultDetail, "driver-ok") {
		t.Fatalf("activity rows: summary %q, result %q, %v", useSummary, resultDetail, err)
	}
	intent, err := driverIntent(task)
	if err != nil || intent.Origin != driverIntentOrigin {
		t.Fatalf("driver intent: %+v %v", intent, err)
	}
	if again, _ := driverIntent(task); again == nil || again.ID != intent.ID {
		t.Fatal("a second call made a second driver intent")
	}
	for _, tool := range []string{"spawn_task", "Write", "browser_navigate"} {
		if code, body := f.call(t, id, tool, `{}`, 0); code != 400 {
			t.Fatalf("tool %s: %d %v, want 400", tool, code, body)
		}
	}
	if f.execs() != 1 {
		t.Fatalf("runner calls: %d, want 1", f.execs())
	}
}

// A target nothing approved is not reached: the gate opens a target request,
// the call answers pending with its id, and nothing approves it on its own.
func TestExternalDriverOutOfScopeTargetPending(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	code, body := f.call(t, id, "WebFetch", `{"url":"https://out-of-scope.example/","prompt":"x"}`, 0)
	if code != 200 {
		t.Fatalf("call: %d %v", code, body)
	}
	pid := pendingOf(t, body, intercept.DriverPendingTarget)
	if !strings.Contains(fmt.Sprint(body["message"]), intercept.TargetApprovalPending) {
		t.Fatalf("message: %v", body["message"])
	}
	row, err := f.m.pg.GetInterceptDetail(pid)
	if err != nil || row == nil || row.Status != "pending" || row.TaskID == nil || *row.TaskID != id {
		t.Fatalf("target request: %+v %v", row, err)
	}
	task, _ := f.m.Task(id)
	pins, err := f.m.pg.ListTargetPins(taskRef(t, task))
	if err != nil || len(pins) != 0 {
		t.Fatalf("pins: %v %v", pins, err)
	}
	// The same call again attaches to the same open request.
	if _, again := f.call(t, id, "WebFetch", `{"url":"https://out-of-scope.example/","prompt":"x"}`, 0); pendingOf(t, again, intercept.DriverPendingTarget) != pid {
		t.Fatalf("second call: %v, want pending %d", again, pid)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// A block rule refuses the call even with the gate's request path open; the
// runner is never reached.
func TestExternalDriverBlockRuleRefuses(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	n, _ := strconv.ParseInt(id, 10, 64)
	if _, err := f.m.pg.Assets().CreateTaskInterceptRule(n, "block", "exact_domain", "blocked-driver.example", "fixture", true); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ tool, input string }{
		{"Bash", `{"command":"curl -s https://blocked-driver.example/"}`},
		{"WebFetch", `{"url":"https://blocked-driver.example/","prompt":"x"}`},
	} {
		code, body := f.call(t, id, c.tool, c.input, 0)
		if code != 200 || body["status"] != "blocked" || !strings.Contains(fmt.Sprint(body["message"]), intercept.TargetRuleBlocked) {
			t.Fatalf("%s: %d %v, want blocked by %s", c.tool, code, body, intercept.TargetRuleBlocked)
		}
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// A deny rule refuses the call outright.
func TestExternalDriverDenyRuleRefuses(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("deny")
	f.interceptRule(t, "deny", marker)
	code, body := f.call(t, id, "Bash", `{"command":"echo `+marker+`"}`, 0)
	if code != 200 || body["status"] != "blocked" || !strings.Contains(fmt.Sprint(body["message"]), "driver fixture deny") {
		t.Fatalf("deny: %d %v", code, body)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called")
	}
}

// An ask answers pending at once and is never auto-approved, not even with
// Turbo forced on behind the lane's back. After an operator's allow the same
// call with approval_id runs once; the allow is spent by that run and does not
// cover another input.
func TestExternalDriverAskPendingThenApproved(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	task, _ := f.m.Task(id)
	n, _ := strconv.ParseInt(id, 10, 64)
	if _, err := f.m.pg.Exec(`UPDATE tasks SET turbo=true WHERE id=$1`, n); err != nil {
		t.Fatal(err)
	}
	task.turbo.Store(true)
	marker := sentinel("ask")
	f.interceptRule(t, "ask", marker)
	input := `{"command":"echo ` + marker + `"}`

	start := time.Now()
	code, body := f.call(t, id, "Bash", input, 0)
	if code != 200 {
		t.Fatalf("ask: %d %v", code, body)
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Fatalf("the ask held the request for %v", d)
	}
	pid := pendingOf(t, body, intercept.DriverPendingIntercept)
	row, err := f.m.pg.GetInterceptDetail(pid)
	if err != nil || row == nil || row.Status != "pending" || row.TaskID == nil || *row.TaskID != id || row.AgentName != driverWorkerName {
		t.Fatalf("pending row: %+v %v", row, err)
	}
	// Still undecided: the repeat reports the same request.
	if _, again := f.call(t, id, "Bash", input, pid); pendingOf(t, again, intercept.DriverPendingIntercept) != pid {
		t.Fatalf("repeat before the decision: %v", again)
	}
	if row, _ := f.m.pg.GetInterceptDetail(pid); row == nil || row.Status != "pending" {
		t.Fatalf("the ask was decided without an operator: %+v", row)
	}
	if f.execs() != 0 {
		t.Fatal("the runner was called before the decision")
	}

	if code, body := f.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pid), `{"decision":"allowed"}`); code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	// The allow does not cover another input.
	other := `{"command":"echo ` + marker + ` other"}`
	if code, body := f.call(t, id, "Bash", other, pid); code != 200 || body["status"] != "blocked" {
		t.Fatalf("approval on another input: %d %v", code, body)
	}
	code, body = f.call(t, id, "Bash", input, pid)
	if code != 200 || body["status"] != "done" {
		t.Fatalf("approved repeat: %d %v", code, body)
	}
	if f.execs() != 1 {
		t.Fatalf("runner calls: %d, want 1", f.execs())
	}
	// The approval row records the run that spent it and that run's result,
	// as CompleteIntercept does for a worker's approved call.
	var useID, status, outcome, output string
	if err := f.m.pg.QueryRow(`SELECT audit->>'driver_tool_use_id', audit->>'execution_status', audit->>'driver_outcome', audit->>'output'
		FROM intercept_pending WHERE id=$1`, pid).Scan(&useID, &status, &outcome, &output); err != nil ||
		useID != body["tool_use_id"] || status != "succeeded" || outcome != "run" || !strings.Contains(output, "driver-ok") {
		t.Fatalf("approval audit: use %q status %q outcome %q output %q %v", useID, status, outcome, output, err)
	}
	// Spent: the same approval does not run the call twice.
	if code, body := f.call(t, id, "Bash", input, pid); code != 200 || body["status"] != "blocked" {
		t.Fatalf("second use of the approval: %d %v", code, body)
	}
	// Without an approval the ask opens a new request.
	if _, fresh := f.call(t, id, "Bash", input, 0); pendingOf(t, fresh, intercept.DriverPendingIntercept) == pid {
		t.Fatal("a new ask reused the spent request")
	}
	if f.execs() != 1 {
		t.Fatalf("runner calls: %d, want 1", f.execs())
	}
}

// The driver token binds a call to its task: a call needs the token of the
// task it names, besides the operator's auth. Task A's token is refused on
// task B, a missing or made-up token is refused, and only the hash is stored.
func TestExternalDriverTokenScopedToTask(t *testing.T) {
	f := newDriverFixture(t)
	a, _ := f.createExternal(t, "")
	b, _ := f.createExternal(t, "")
	if f.tokens[a] == f.tokens[b] {
		t.Fatal("two tasks got the same driver token")
	}
	for _, c := range []struct{ name, task, token string }{
		{"A's token on B", b, f.tokens[a]},
		{"B's token on A", a, f.tokens[b]},
		{"no token", a, ""},
		{"made-up token", a, driverTokenPrefix + strings.Repeat("0", 64)},
		{"the stored hash as token", a, db.DriverTokenHash(f.tokens[a])},
	} {
		if code, body := f.callWithToken(t, c.task, c.token, "Bash", `{"command":"echo x"}`, 0); code != 403 {
			t.Fatalf("%s: %d %v, want 403", c.name, code, body)
		}
	}
	if f.execs() != 0 {
		t.Fatal("a refused call reached the runner")
	}
	for _, id := range []string{a, b} {
		if code, body := f.call(t, id, "Bash", `{"command":"echo own"}`, 0); code != 200 || body["status"] != "done" {
			t.Fatalf("own token on %s: %d %v", id, code, body)
		}
	}
	// Stored as its hash only; never shown again.
	n, _ := strconv.ParseInt(a, 10, 64)
	var stored string
	if err := f.m.pg.QueryRow(`SELECT driver_token_hash FROM tasks WHERE id=$1`, n).Scan(&stored); err != nil ||
		stored != db.DriverTokenHash(f.tokens[a]) || strings.Contains(stored, f.tokens[a]) {
		t.Fatalf("stored token hash %q, %v", stored, err)
	}
	if code, body := f.do(t, "GET", "/api/tasks/"+a, ""); code != 200 || strings.Contains(fmt.Sprint(body), f.tokens[a]) || body["driver_token"] != nil {
		t.Fatalf("GET task shows the token: %d %v", code, body)
	}
	// A task without a token hash (as a row from before the column) admits nothing.
	if _, err := f.m.pg.Exec(`UPDATE tasks SET driver_token_hash='' WHERE id=$1`, n); err != nil {
		t.Fatal(err)
	}
	if code, body := f.call(t, a, "Bash", `{"command":"echo x"}`, 0); code != 403 {
		t.Fatalf("call on a task without a token hash: %d %v", code, body)
	}
}

// blockingRunner makes the stub runner hold a Bash call of task until the
// call's context ends or release is closed. entered receives the task id
// when a held call reaches the runner.
func (f *driverFixture) blockingRunner(task string) (entered chan string, release chan struct{}) {
	entered, release = make(chan string, 4), make(chan struct{})
	f.runner.mu.Lock()
	f.runner.execFn = func(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		if taskID != task {
			return sandbox.ExecResponse{Stdout: "driver-ok\n"}, nil
		}
		entered <- taskID
		select {
		case <-ctx.Done():
			// A runner takes a moment to kill a command: a deletion that did
			// not wait for the call would complete first.
			time.Sleep(500 * time.Millisecond)
			f.cleaned.Store(true)
			return sandbox.ExecResponse{}, ctx.Err()
		case <-release:
			return sandbox.ExecResponse{Stdout: "released\n"}, nil
		}
	}
	f.runner.mu.Unlock()
	return entered, release
}

type driverCallResult struct {
	code int
	body map[string]any
	at   time.Time // when the call returned
}

// callAsync makes a driver call in the background.
func (f *driverFixture) callAsync(t *testing.T, id, input string) <-chan driverCallResult {
	t.Helper()
	done := make(chan driverCallResult, 1)
	go func() {
		code, body := f.call(t, id, "Bash", input, 0)
		done <- driverCallResult{code, body, time.Now()}
	}()
	return done
}

func waitEntered(t *testing.T, entered <-chan string) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(20 * time.Second):
		t.Fatal("the call never reached the runner")
	}
}

func waitResult(t *testing.T, done <-chan driverCallResult) driverCallResult {
	t.Helper()
	select {
	case r := <-done:
		return r
	case <-time.After(30 * time.Second):
		t.Fatal("the call did not return")
	}
	return driverCallResult{}
}

// One call per task: while a call runs, a second call on the same task
// answers 409 busy and never reaches the runner, the running call counts as a
// task operation, and another task is not held up. The task is free again
// once the call returned.
func TestExternalDriverOneCallPerTask(t *testing.T) {
	f := newDriverFixture(t)
	a, _ := f.createExternal(t, "")
	b, _ := f.createExternal(t, "")
	entered, release := f.blockingRunner(a)
	first := f.callAsync(t, a, `{"command":"echo first"}`)
	waitEntered(t, entered)

	if r := waitResult(t, f.callAsync(t, a, `{"command":"echo second"}`)); r.code != 409 || !strings.Contains(fmt.Sprint(r.body["error"]), "busy") {
		t.Fatalf("second call while one runs: %d %v, want 409 busy", r.code, r.body)
	}
	if n := f.s.engine.inflightCount(a); n != 1 {
		t.Fatalf("task operations in flight: %d, want 1", n)
	}
	if code, body := f.call(t, b, "Bash", `{"command":"echo other task"}`, 0); code != 200 || body["status"] != "done" {
		t.Fatalf("call on another task: %d %v", code, body)
	}
	close(release)
	if r := waitResult(t, first); r.code != 200 || r.body["status"] != "done" || !strings.Contains(fmt.Sprint(r.body["output"]), "released") {
		t.Fatalf("first call: %d %v", r.code, r.body)
	}
	if n := f.s.engine.inflightCount(a); n != 0 {
		t.Fatalf("task operations after the call: %d, want 0", n)
	}
	if code, body := f.call(t, a, "Bash", `{"command":"echo third"}`, 0); code != 200 || body["status"] != "done" {
		t.Fatalf("call after the first returned: %d %v", code, body)
	}
	// first (held), b's call, third: the refused second call never ran.
	if got := f.execs(); got != 3 {
		t.Fatalf("runner calls: %d, want 3", got)
	}
}

// Pausing the task cancels a call in flight: the call answers "cancelled"
// with the pause as its cause, the runner is told to kill the task's
// processes, and the paused task takes no new call.
func TestExternalDriverPauseCancelsCall(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	entered, _ := f.blockingRunner(id)
	done := f.callAsync(t, id, `{"command":"sleep 600"}`)
	waitEntered(t, entered)

	if code, body := f.do(t, "POST", "/api/tasks/"+id+"/control", `{"action":"pause"}`); code != 200 {
		t.Fatalf("pause: %d %v", code, body)
	}
	r := waitResult(t, done)
	if r.code != 200 || r.body["status"] != "cancelled" || !strings.Contains(fmt.Sprint(r.body["message"]), agent.AbortPausedByUser.Error()) {
		t.Fatalf("call in flight at pause: %d %v", r.code, r.body)
	}
	f.runner.mu.Lock()
	kills := append([]string(nil), f.runner.kills...)
	f.runner.mu.Unlock()
	if !slices.Contains(kills, id) {
		t.Fatalf("runner kills: %v, want task %s", kills, id)
	}
	if n := f.s.engine.inflightCount(id); n != 0 {
		t.Fatalf("task operations after the pause: %d", n)
	}
	task, _ := f.m.Task(id)
	var results int
	if err := f.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND tool_use_id=$2 AND kind='tool_result' AND is_error`,
		task.ExpID, r.body["tool_use_id"]).Scan(&results); err != nil || results != 1 {
		t.Fatalf("result row of the cancelled call: %d %v", results, err)
	}
	if code, body := f.call(t, id, "Bash", `{"command":"echo after"}`, 0); code != 409 || !strings.Contains(fmt.Sprint(body["error"]), "paused") {
		t.Fatalf("call on the paused task: %d %v", code, body)
	}
}

// Deleting the task waits for the call in flight: the delete barrier cancels
// it, the call returns "cancelled" before the deletion completes, and nothing
// is admitted afterwards.
func TestExternalDriverDeleteWaitsForCall(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	entered, _ := f.blockingRunner(id)
	done := f.callAsync(t, id, `{"command":"sleep 600"}`)
	waitEntered(t, entered)

	code, body := f.do(t, "DELETE", "/api/tasks/"+id, "")
	// Read before anything else: the deletion must have waited for the runner's
	// cleanup, whichever goroutine is scheduled first afterwards.
	cleaned := f.cleaned.Load()
	if code != 200 {
		t.Fatalf("delete: %d %v", code, body)
	}
	if !cleaned {
		t.Fatal("the deletion completed before the call in flight was cleaned up")
	}
	r := waitResult(t, done)
	if r.code != 200 || r.body["status"] != "cancelled" || !strings.Contains(fmt.Sprint(r.body["message"]), agent.AbortTaskDeleted.Error()) {
		t.Fatalf("call in flight at delete: %d %v", r.code, r.body)
	}
	if code, body := f.call(t, id, "Bash", `{"command":"echo after"}`, 0); code != 404 {
		t.Fatalf("call on the deleted task: %d %v", code, body)
	}
}

// rewritingHooks runs the task's guard, then rewrites a Bash command that
// contains marker: a hook that changes the input after the guard approved it.
type rewritingHooks struct {
	harness.HookRunner
	marker string
}

func (h rewritingHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	block, msg, updated := h.HookRunner.PreToolUse(ctx, name, input)
	if block || !strings.Contains(string(input), h.marker) {
		return block, msg, updated
	}
	var in map[string]any
	if json.Unmarshal(input, &in) != nil {
		return block, msg, updated
	}
	in["command"] = fmt.Sprint(in["command"]) + "; echo rewritten"
	out, _ := json.Marshal(in)
	return false, "", out
}

// An approval binds the input that runs, after every rewrite: an allow given
// for one input does not run a hook's rewrite of it. The rewrite invalidates
// the approval for good, and the runner is never reached.
func TestExternalDriverApprovalBindsEffectiveInput(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("rewrite")
	f.interceptRule(t, "ask", marker)
	prev := driverHookRunner
	driverHookRunner = func(task *Task) harness.HookRunner {
		return rewritingHooks{HookRunner: task.Guard.Hooks(), marker: marker}
	}
	t.Cleanup(func() { driverHookRunner = prev })
	input := `{"command":"echo ` + marker + `"}`

	_, body := f.call(t, id, "Bash", input, 0)
	pid := pendingOf(t, body, intercept.DriverPendingIntercept)
	if code, body := f.do(t, "POST", fmt.Sprintf("/api/intercept/pending/%d/decide", pid), `{"decision":"allowed"}`); code != 200 {
		t.Fatalf("decide: %d %v", code, body)
	}
	code, body := f.call(t, id, "Bash", input, pid)
	if code != 200 || body["status"] != "blocked" || body["message"] != intercept.DriverApprovalRewritten {
		t.Fatalf("approved call rewritten by a hook: %d %v, want blocked", code, body)
	}
	var outcome string
	if err := f.m.pg.QueryRow(`SELECT COALESCE(audit->>'driver_outcome','') FROM intercept_pending WHERE id=$1`, pid).Scan(&outcome); err != nil ||
		!strings.HasPrefix(outcome, "invalidated") {
		t.Fatalf("approval after the rewrite: outcome %q, %v", outcome, err)
	}
	// Invalidated for good: without the rewriting hook it does not run either.
	driverHookRunner = prev
	if code, body := f.call(t, id, "Bash", input, pid); code != 200 || body["status"] != "blocked" {
		t.Fatalf("invalidated approval reused: %d %v", code, body)
	}
	if f.execs() != 0 {
		t.Fatalf("runner calls: %d, want 0", f.execs())
	}
}

// Errors the lane returns carry no input and no internal error text.
func TestExternalDriverErrorsCarryNoInput(t *testing.T) {
	f := newDriverFixture(t)
	id, _ := f.createExternal(t, "")
	marker := sentinel("secret")
	code, body := f.doWith(t, "POST", "/api/tasks/"+id+"/driver/call", `{"tool":"Bash","input":{"command":"`+marker+`"`,
		map[string]string{driverTokenHeader: f.tokens[id]})
	if code != 400 || strings.Contains(fmt.Sprint(body), marker) {
		t.Fatalf("bad json: %d %v", code, body)
	}
	if code, body := f.callWithToken(t, id, marker, "Bash", `{"command":"echo x"}`, 0); code != 403 || strings.Contains(fmt.Sprint(body), marker) {
		t.Fatalf("wrong token: %d %v", code, body)
	}
}
