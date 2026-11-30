package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mkilijanek/artex/llmreplay"
)

const canary = "ZZ-CANARY-ZZ"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type outcome struct {
	code           int
	stdout, stderr string
}

func (o outcome) all() string { return o.stdout + "\n" + o.stderr }

// runOnce runs a command that is expected to end by itself.
func runOnce(t *testing.T, env map[string]string, args ...string) outcome {
	t.Helper()
	var out, errb syncBuf
	done := make(chan int, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	go func() { done <- run(ctx, args, &out, &errb, func(k string) string { return env[k] }) }()
	select {
	case code := <-done:
		return outcome{code, out.String(), errb.String()}
	case <-time.After(8 * time.Second):
		cancel()
		<-done
		t.Fatalf("the command did not end by itself; it was serving? stdout=%q", out.String())
		return outcome{}
	}
}

type serving struct {
	t       *testing.T
	addr    string
	cancel  context.CancelFunc
	done    chan int
	out     *syncBuf
	errb    *syncBuf
	stopped bool
}

var listeningRe = regexp.MustCompile(`(?m)^listening (\S+)$`)

// startServe runs the server until stop is called.
func startServe(t *testing.T, env map[string]string, args ...string) *serving {
	t.Helper()
	s := &serving{t: t, done: make(chan int, 1), out: &syncBuf{}, errb: &syncBuf{}}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() { s.done <- run(ctx, args, s.out, s.errb, func(k string) string { return env[k] }) }()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if m := listeningRe.FindStringSubmatch(s.out.String()); m != nil {
			s.addr = m[1]
			t.Cleanup(func() {
				s.cancel()
				if !s.stopped {
					select {
					case <-s.done:
					case <-time.After(10 * time.Second):
					}
				}
			})
			return s
		}
		select {
		case code := <-s.done:
			t.Fatalf("the server ended with %d before it listened: %s", code, s.errb.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	t.Fatalf("the server did not report its address: stdout=%q stderr=%q", s.out.String(), s.errb.String())
	return nil
}

func (s *serving) stop() outcome {
	s.t.Helper()
	s.cancel()
	select {
	case code := <-s.done:
		s.stopped = true
		return outcome{code, s.out.String(), s.errb.String()}
	case <-time.After(10 * time.Second):
		s.t.Fatal("the server did not stop")
		return outcome{}
	}
}

func (s *serving) post(path, body string, hdr map[string]string) (int, string) {
	s.t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://"+s.addr+path, strings.NewReader(body))
	if err != nil {
		s.t.Fatal(err)
	}
	for k, v := range hdr {
		if k == "Host" {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		s.t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

const (
	graphFixture = `{"schema":"artex.llmreplay/v1","id":"cli-test","description":"cli test","provenance":{"kind":"synthetic"},"dialect":"openai-chat",` +
		`"usage":{"mode":"scripted"},"tools_allowed":["list_facts"],"lanes":[{"name":"worker","match":{"session_role":"worker"},"per_session":true,` +
		`"on_exhausted":"end_turn","steps":[{"respond":{"text":"hello","stop":"end_turn"},"usage":{"input":10,"output":2}}]}]}`
)

func fixtureWithStep(step string, tools string) string {
	return `{"schema":"artex.llmreplay/v1","id":"cli-test","description":"cli test","provenance":{"kind":"synthetic"},"dialect":"openai-chat",` +
		`"usage":{"mode":"scripted"},"tools_allowed":[` + tools + `],"lanes":[{"name":"worker","match":{"session_role":"worker"},"per_session":true,` +
		`"on_exhausted":"end_turn","steps":[` + step + `]}]}`
}

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const chatBody = `{"model":"m","messages":[{"role":"system","content":"sys"},{"role":"user","content":"hi"}]}`

var workerHdr = map[string]string{"X-Session-Id": "exp1-worker-i1"}

// ---- refusals

func TestListenRefusesWildcardAndNames(t *testing.T) {
	fx := writeFile(t, "f.json", graphFixture)
	for _, addr := range []string{"0.0.0.0:0", "[::]:0", ":0", "localhost:0", "0.0.0.0", "[::ffff:0.0.0.0]:0", "224.0.0.1:80"} {
		o := runOnce(t, nil, "--fixture", fx, "--listen", addr)
		if o.code == 0 || strings.Contains(o.stdout, "listening") || o.stderr == "" {
			t.Errorf("--listen %s: code %d, stdout %q, stderr %q", addr, o.code, o.stdout, o.stderr)
		}
	}
}

func TestOptionsThatForwardOrWidenDoNotExist(t *testing.T) {
	fx := writeFile(t, "f.json", graphFixture)
	for _, opt := range []string{"--upstream", "--forward", "--proxy", "--record", "--allow-non-loopback", "--wildcard"} {
		o := runOnce(t, nil, "--fixture", fx, opt, "http://127.0.0.1:1")
		if o.code == 0 || strings.Contains(o.stdout, "listening") {
			t.Errorf("%s was accepted: code %d", opt, o.code)
		}
	}
	if o := runOnce(t, nil, "--fixture", fx, "extra-argument"); o.code == 0 {
		t.Error("a positional argument was accepted")
	}
	if o := runOnce(t, nil); o.code == 0 {
		t.Error("no fixture was accepted")
	}
	if o := runOnce(t, nil, "--fixture", filepath.Join(t.TempDir(), "missing.json")); o.code == 0 {
		t.Error("a missing fixture was accepted")
	}
}

func TestFixtureThatFailsTheLinterIsNotServed(t *testing.T) {
	bad := fixtureWithStep(`{"respond":{"text":"fetch http://real-target-host.com/path now","stop":"end_turn"},"usage":{"input":1,"output":1}}`, `"list_facts"`)
	o := runOnce(t, nil, "--fixture", writeFile(t, "bad.json", bad))
	if o.code == 0 || strings.Contains(o.stdout, "listening") {
		t.Fatalf("code %d, stdout %q", o.code, o.stdout)
	}
	if strings.Contains(o.all(), "real-target-host") {
		t.Errorf("the refusal repeats a value of the fixture: %s", o.all())
	}
	if !strings.Contains(o.stderr, "lint") {
		t.Errorf("the refusal does not say the linter refused it: %s", o.stderr)
	}
	broken := runOnce(t, nil, "--fixture", writeFile(t, "broken.json", `{"schema":`))
	if broken.code == 0 {
		t.Error("a broken fixture was accepted")
	}
}

const webFetchStep = `{"respond":{"tool_calls":[{"name":"WebFetch","input":{"url":"{{LAB_A}}/page"}}],"stop":"tool_use"},"usage":{"input":1,"output":1}}`
const sleepStep = `{"respond":{"tool_calls":[{"name":"sleep","input":{"seconds":0}}],"stop":"tool_use"},"usage":{"input":1,"output":1}}`

func TestPlaceholderFixtureNeedsLabMappings(t *testing.T) {
	fx := writeFile(t, "ph.json", fixtureWithStep(webFetchStep, `"WebFetch"`))
	o := runOnce(t, nil, "--fixture", fx)
	if o.code == 0 || strings.Contains(o.stdout, "listening") {
		t.Fatalf("without a mapping: code %d, stdout %q", o.code, o.stdout)
	}
	o = runOnce(t, nil, "--fixture", fx, "--lab", "LAB_B=http://127.0.0.1:9001")
	if o.code == 0 || strings.Contains(o.stdout, "listening") {
		t.Fatalf("with a mapping for the wrong placeholder: code %d", o.code)
	}
	s := startServe(t, nil, "--fixture", fx, "--lab", "LAB_A=http://127.0.0.1:9001")
	if o := s.stop(); o.code != 0 {
		t.Errorf("with the mapping: exit %d, %s", o.code, o.stderr)
	}
}

func TestNonGraphToolNeedsLabMappings(t *testing.T) {
	fx := writeFile(t, "sleep.json", fixtureWithStep(sleepStep, `"sleep"`))
	o := runOnce(t, nil, "--fixture", fx)
	if o.code == 0 || strings.Contains(o.stdout, "listening") {
		t.Fatalf("without a mapping: code %d", o.code)
	}
	s := startServe(t, nil, "--fixture", fx, "--lab", "LAB_A=http://127.0.0.1:9001")
	if o := s.stop(); o.code != 0 {
		t.Errorf("with a mapping: exit %d, %s", o.code, o.stderr)
	}
	graph := writeFile(t, "graph.json", fixtureWithStep(`{"respond":{"tool_calls":[{"name":"list_facts","input":{}}],"stop":"tool_use"},"usage":{"input":1,"output":1}}`, `"list_facts"`))
	g := startServe(t, nil, "--fixture", graph)
	if o := g.stop(); o.code != 0 {
		t.Errorf("a graph-only fixture needs no mapping: exit %d, %s", o.code, o.stderr)
	}
}

// The standalone binary never serves a Bash call, with lab mappings or without.
const bashStep = `{"respond":{"tool_calls":[{"name":"Bash","input":{"command":"true"}}],"stop":"tool_use"},"usage":{"input":1,"output":1}}`

func TestStandaloneBinaryRefusesBash(t *testing.T) {
	fx := writeFile(t, "bash.json", fixtureWithStep(bashStep, `"Bash"`))
	for name, args := range map[string][]string{
		"without lab mappings": {"--fixture", fx},
		"with a lab mapping":   {"--fixture", fx, "--lab", "LAB_A=http://127.0.0.1:9001"},
	} {
		o := runOnce(t, nil, args...)
		if o.code == 0 || strings.Contains(o.stdout, "listening") {
			t.Errorf("%s: a fixture that calls Bash was served: code %d, stdout %q", name, o.code, o.stdout)
		}
		if !strings.Contains(o.stderr, "Bash") {
			t.Errorf("%s: the refusal does not name the tool: %s", name, o.stderr)
		}
	}
}

func TestLabMappingsAreLoopbackOnly(t *testing.T) {
	fx := writeFile(t, "ph.json", fixtureWithStep(webFetchStep, `"WebFetch"`))
	for _, lab := range []string{
		"LAB_A=http://192.0.2.1:9001", "LAB_A=http://example.com:9001", "LAB_A=http://localhost.example.com:9001", "LAB_A=https://127.0.0.1:9001",
		"LAB_A=http://127.0.0.1", "LAB_A=http://127.0.0.1:0", "LAB_A=http://127.0.0.1:99999", "LAB_A=http://user@127.0.0.1:9001", "LAB_A=http://127.0.0.1:9001/x?y=1",
		"LAB_A=http://127.0.0.1:9001/path", "LAB_A=http://127.0.0.1:9001#f", "LAB_C=http://127.0.0.1:9001", "lab_a=http://127.0.0.1:9001", "LAB_A", "=http://127.0.0.1:9001",
		"LAB_A=", "LAB_A=127.0.0.1:9001", "LAB_A=http://[::ffff:192.0.2.1]:9001", "WORKDIR=http://127.0.0.1:9001",
	} {
		o := runOnce(t, nil, "--fixture", fx, "--lab", lab)
		if o.code == 0 || strings.Contains(o.stdout, "listening") {
			t.Errorf("--lab %s was accepted", lab)
		}
	}
	dup := runOnce(t, nil, "--fixture", fx, "--lab", "LAB_A=http://127.0.0.1:9001", "--lab", "LAB_A=http://127.0.0.1:9002")
	if dup.code == 0 {
		t.Error("the same lab given twice was accepted")
	}
	for _, ok := range []string{"LAB_A=http://127.0.0.1:9001", "LAB_A=http://[::1]:9001", "LAB_A=http://localhost:9001", "LAB_A=http://127.0.0.1:9001/"} {
		s := startServe(t, nil, "--fixture", fx, "--lab", ok)
		if o := s.stop(); o.code != 0 {
			t.Errorf("--lab %s: exit %d: %s", ok, o.code, o.stderr)
		}
	}
}

func TestAllowPeerIsValidatedAndReplacesTheLoopbackRule(t *testing.T) {
	fx := writeFile(t, "f.json", graphFixture)
	for _, cidr := range []string{"0.0.0.0/0", "::/0", "not-a-cidr", "10.0.0.0", "", "10.0.0.0/8", "10.0.0.0/15", "2001:db8::/47", "::/1"} {
		if o := runOnce(t, nil, "--fixture", fx, "--allow-peer", cidr); o.code == 0 || strings.Contains(o.stdout, "listening") {
			t.Errorf("--allow-peer %q accepted", cidr)
		}
	}
	s := startServe(t, nil, "--fixture", fx, "--allow-peer", "10.0.0.0/16")
	if code, _ := s.post("/v1/chat/completions", chatBody, workerHdr); code != http.StatusForbidden {
		t.Errorf("a loopback peer outside the admitted range got %d, want 403", code)
	}
	s.stop()
}

func TestReportPathFromTheEnvironmentIsChecked(t *testing.T) {
	fx := writeFile(t, "f.json", graphFixture)
	for _, p := range []string{"relative.jsonl", "/tmp/benchmark-results/r.jsonl", "/a/../b.jsonl"} {
		o := runOnce(t, map[string]string{"ARTEX_REPLAY_REPORT": p}, "--fixture", fx)
		if o.code == 0 || strings.Contains(o.stdout, "listening") {
			t.Errorf("report path %q accepted", p)
		}
	}
}

// ---- serving

func TestServesTheFixtureOnTheDefaultLoopbackAddress(t *testing.T) {
	s := startServe(t, nil, "--fixture", writeFile(t, "f.json", graphFixture))
	if !strings.HasPrefix(s.addr, "127.0.0.1:") || strings.HasSuffix(s.addr, ":0") {
		t.Fatalf("address %q: the default must be one loopback address with the bound port", s.addr)
	}
	code, body := s.post("/v1/chat/completions", chatBody, workerHdr)
	if code != 200 || !strings.Contains(body, `"hello"`) {
		t.Fatalf("answer %d %s", code, body)
	}
	o := s.stop()
	if o.code != 0 {
		t.Errorf("exit %d: %s", o.code, o.stderr)
	}
	if !strings.Contains(o.all(), "lane=worker step=0 status=200") {
		t.Errorf("the log has no line for the request:\n%s", o.all())
	}
}

var logLineRe = regexp.MustCompile(`request seq=\d+ dialect=\S+ lane=\S+ step=-?\d+ status=\d+ bytes=\d+ messages=\d+ tools=\d+ stream=(true|false)`)

func TestLogLinesHoldLaneStepAndSizesOnly(t *testing.T) {
	s := startServe(t, nil, "--fixture", writeFile(t, "f.json", graphFixture))
	s.post("/v1/chat/completions", chatBody, workerHdr)
	s.post("/v1/chat/completions", chatBody, map[string]string{"X-Session-Id": "exp1-planner"}) // no lane
	o := s.stop()
	lines := 0
	for _, l := range strings.Split(o.all(), "\n") {
		if strings.HasPrefix(l, "request ") {
			lines++
			if !logLineRe.MatchString(l) {
				t.Errorf("log line has another shape: %q", l)
			}
		}
	}
	if lines != 2 {
		t.Errorf("%d request lines, want 2:\n%s", lines, o.all())
	}
	if !strings.Contains(o.all(), "lane=- step=-1 status=599") {
		t.Errorf("the unmatched request is not logged by name and size:\n%s", o.all())
	}
	if o.code == 0 {
		t.Error("a run that left a request unmatched must not exit 0")
	}
}

func TestUnmatchedAndErrorPathsNeverPrintTheCanary(t *testing.T) {
	report := filepath.Join(t.TempDir(), "report.jsonl")
	s := startServe(t, map[string]string{"ARTEX_REPLAY_REPORT": report}, "--fixture", writeFile(t, "f.json", graphFixture))
	hdr := func(extra map[string]string) map[string]string {
		h := map[string]string{"Authorization": "Bearer " + canary, "X-Session-Id": "exp1-planner", "X-Api-Key": canary}
		for k, v := range extra {
			h[k] = v
		}
		return h
	}
	body := `{"model":"` + canary + `","messages":[{"role":"system","content":"` + canary + `"},{"role":"user","content":"` + canary + `"}]}`
	s.post("/v1/chat/completions", body, hdr(nil))                                                        // unmatched
	s.post("/v1/chat/completions", `{"model":"`+canary+`","messages":`, hdr(nil))                         // malformed body
	s.post("/v1/messages", body, hdr(nil))                                                                // a dialect the fixture does not serve
	s.post("/v1/chat/completions"+"?q="+canary, body, hdr(map[string]string{"Host": "other.test"}))       // unknown host
	s.post("/v1/chat/completions", body, hdr(map[string]string{"Origin": "http://" + canary + ".test"}))  // origin
	s.post("/"+canary, body, hdr(nil))                                                                    // unknown path
	s.post("/v1/chat/completions", body, hdr(map[string]string{"X-Session-Id": "exp1-worker-" + canary})) // matched, canary in the session id
	o := s.stop()
	if o.code == 0 {
		t.Error("expected a non-zero exit after unmatched and refused requests")
	}
	data, err := os.ReadFile(report)
	if err != nil {
		t.Fatalf("no report was written: %v", err)
	}
	if strings.Contains(o.all(), canary) {
		t.Errorf("a log line holds the canary:\n%s", o.all())
	}
	if strings.Contains(string(data), canary) {
		t.Error("the report holds the canary")
	}
	for _, want := range []string{"status=599", "refused=", "rejected="} {
		if !strings.Contains(o.all(), want) {
			t.Errorf("the log does not show %q:\n%s", want, o.all())
		}
	}
	if !strings.Contains(string(data), `"lanes"`) {
		t.Errorf("the report is not the run summary: %s", data)
	}
}

// ---- the compare subcommand

func row(variant, runKind string, tweak func(*llmreplay.Row)) llmreplay.Row {
	r := llmreplay.Row{
		Schema: llmreplay.ReportSchemaV1, RunKind: runKind, Variant: variant, Commit: "c", Flags: map[string]string{},
		SDKVersion: "v1", GoVersion: "go1", Dialect: "openai-chat", UsageMode: "live", Model: "m", ContextWindowK: 128, Lane: "*", Status: "done",
		Calls:         llmreplay.RowCalls{UsageRows: llmreplay.Counted(10)},
		ProviderUsage: llmreplay.RowUsage{Input: llmreplay.Provider(1000), Output: llmreplay.Provider(100), CacheRead: llmreplay.Provider(5), CacheWrite: llmreplay.Provider(5)},
		Quality: llmreplay.RowQuality{GoalsProven: llmreplay.Counted(4), Goals: llmreplay.Counted(6), DuplicateFindings: llmreplay.Counted(1), Facts: llmreplay.Counted(100),
			JudgeGates: map[string]llmreplay.Count{"points": llmreplay.Counted(3)}},
		TurnsPerIntent: &llmreplay.RowTurns{P50: llmreplay.Counted(10), P90: llmreplay.Counted(12), Max: llmreplay.Counted(14)},
	}
	if tweak != nil {
		tweak(&r)
	}
	return r
}

func rowFile(t *testing.T, name string, r llmreplay.Row) string {
	t.Helper()
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return writeFile(t, name, string(b))
}

func TestCompareSubcommandComparesTwoRows(t *testing.T) {
	a := rowFile(t, "a.json", row("L", "live", nil))
	b := rowFile(t, "b.json", row("K", "live", func(r *llmreplay.Row) { r.ProviderUsage.Input = llmreplay.Provider(800) }))
	o := runOnce(t, nil, "compare", a, b)
	if o.code != 0 {
		t.Fatalf("exit %d: %s", o.code, o.stderr)
	}
	var res llmreplay.Result
	if err := json.Unmarshal([]byte(o.stdout), &res); err != nil {
		t.Fatalf("the output is not a result: %v\n%s", err, o.stdout)
	}
	if !res.Comparable {
		t.Fatalf("not comparable: %s", res.Reason)
	}
	found := false
	for _, c := range res.Cells {
		if c.Field == "provider_usage.input" {
			found = true
			if c.Kind != llmreplay.KindRelativeChange || c.Percent != "-20.0%" {
				t.Errorf("provider_usage.input: %+v", c)
			}
		}
	}
	if !found {
		t.Error("no cell for provider_usage.input")
	}
	// A replay row against a live row is not comparable, and the output says why.
	rp := rowFile(t, "r.json", row("B", "replay", nil))
	o = runOnce(t, nil, "compare", a, rp)
	if o.code != 0 || !strings.Contains(o.stdout, "not comparable") || !strings.Contains(o.stdout, "run_kind") {
		t.Errorf("exit %d: %s", o.code, o.stdout)
	}
}

func TestCompareSubcommandRefusals(t *testing.T) {
	good := rowFile(t, "a.json", row("L", "live", nil))
	for name, args := range map[string][]string{
		"one file":           {"compare", good},
		"missing file":       {"compare", good, filepath.Join(t.TempDir(), "missing.json")},
		"not a row":          {"compare", good, writeFile(t, "x.json", `{"schema":"nope"}`)},
		"unknown subcommand": {"compare", "frobnicate", good},
	} {
		if o := runOnce(t, nil, args...); o.code == 0 {
			t.Errorf("%s: exit 0", name)
		}
	}
}

func TestCompareThresholdsAndCheck(t *testing.T) {
	base := []string{
		rowFile(t, "l1.json", row("L", "live", func(r *llmreplay.Row) { r.Quality.GoalsProven = llmreplay.Counted(3) })),
		rowFile(t, "l2.json", row("L", "live", func(r *llmreplay.Row) { r.Quality.GoalsProven = llmreplay.Counted(4) })),
		rowFile(t, "l3.json", row("L", "live", func(r *llmreplay.Row) { r.Quality.GoalsProven = llmreplay.Counted(5) })),
	}
	o := runOnce(t, nil, "compare", "thresholds", "run-1="+base[0], "run-2="+base[1], "run-3="+base[2])
	if o.code != 0 {
		t.Fatalf("thresholds: exit %d: %s", o.code, o.stderr)
	}
	var th llmreplay.Thresholds
	if err := json.Unmarshal([]byte(o.stdout), &th); err != nil {
		t.Fatalf("not thresholds: %v\n%s", err, o.stdout)
	}
	if g := th.Metrics[llmreplay.MetricGoalsProven]; !g.Value.Equal(4) || g.Bound != llmreplay.BoundFloor {
		t.Errorf("goals threshold: %+v", g)
	}
	if len(th.BaselineRuns) != 3 || th.BaselineRuns[0] != "run-1" {
		t.Errorf("baseline runs: %v", th.BaselineRuns)
	}
	thFile := writeFile(t, "th.json", o.stdout)
	k1 := rowFile(t, "k1.json", row("K", "live", func(r *llmreplay.Row) { r.Quality.GoalsProven = llmreplay.Counted(0) }))
	o = runOnce(t, nil, "compare", "check", "--thresholds", thFile, "--baseline", strings.Join(base, ","), "--k", k1)
	if o.code != 0 {
		t.Fatalf("check: exit %d: %s", o.code, o.stderr)
	}
	var checks []llmreplay.ThresholdCheck
	if err := json.Unmarshal([]byte(o.stdout), &checks); err != nil {
		t.Fatalf("not checks: %v\n%s", err, o.stdout)
	}
	var goals *llmreplay.ThresholdCheck
	for i := range checks {
		if checks[i].Metric == llmreplay.MetricGoalsProven {
			goals = &checks[i]
		}
	}
	if goals == nil || goals.Outcome != llmreplay.OutcomeNotMet || goals.Detail != "regression in goals_proven" {
		t.Errorf("goals check: %+v", goals)
	}
	for _, word := range []string{"percent", "ratio", "%"} {
		if strings.Contains(o.stdout, word) {
			t.Errorf("a threshold check mentions %q", word)
		}
	}
	if o := runOnce(t, nil, "compare", "thresholds", "run-1="+base[0], "run-2="+base[1]); o.code == 0 {
		t.Error("two baseline runs accepted")
	}
	if o := runOnce(t, nil, "compare", "thresholds", base[0], base[1], base[2]); o.code == 0 {
		t.Error("baseline arguments without ids accepted")
	}
}
