package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"iter"
	"log"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	"github.com/mkilijanek/Norma/permission"
	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/llmrec"
)

type meterRec struct {
	mu    sync.Mutex
	calls []meterCall
}

type meterCall struct {
	ri   RunInfo
	name string
}

func (m *meterRec) hook(ri RunInfo, name string) {
	m.mu.Lock()
	m.calls = append(m.calls, meterCall{ri, name})
	m.mu.Unlock()
}

func (m *meterRec) snapshot() []meterCall {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.calls)
}

func installMeter(t *testing.T) *meterRec {
	t.Helper()
	m := &meterRec{}
	SetToolCallHook(m.hook)
	t.Cleanup(func() { SetToolCallHook(nil) })
	return m
}

func okTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:   name,
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("done"), nil
		},
	})
}

func TestToolMeterPanicIsContained(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(orig)
	toolCallHookPanicLog.Store(0)
	toolCallHookSuppressed.Store(0)
	SetToolCallHook(func(RunInfo, string) { panic("SECRET boom") })
	defer SetToolCallHook(nil)

	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 3})
	g := guardPanic(okTool("probe"))
	for i := 0; i < 3; i++ {
		res, err := g.Call(ctx, json.RawMessage(`{}`), nil)
		if err != nil || res.IsError || res.Flatten() != "done" {
			t.Fatalf("a hook panic changed the tool result: res=%q isError=%v err=%v", res.Flatten(), res.IsError, err)
		}
	}
	if n := strings.Count(buf.String(), "[budget] hook panic"); n != 1 {
		t.Fatalf("panic log lines = %d, want 1 (rate limited)\n%s", n, buf.String())
	}
	out := buf.String()
	if strings.Contains(out, "SECRET") {
		t.Fatalf("the panic value must not be logged:\n%s", out)
	}
	if !strings.Contains(out, "hook panic (string)") || !strings.Contains(out, "goroutine ") || !strings.Contains(out, "TestToolMeterPanicIsContained") {
		t.Fatalf("want the panic type and a stack trace:\n%s", out)
	}
	buf.Reset()
	toolCallHookPanicLog.Store(0)
	if _, err := g.Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "2 similar panics suppressed") {
		t.Fatalf("want the suppressed count in the next line:\n%s", buf.String())
	}
}

func TestToolMeterNeedsATaskID(t *testing.T) {
	m := installMeter(t)
	g := guardPanic(okTool("probe"))
	for name, ctx := range map[string]context.Context{
		"no RunInfo":   context.Background(),
		"chat session": WithRunInfo(context.Background(), RunInfo{SessionID: "s1"}),
	} {
		if _, err := g.Call(ctx, json.RawMessage(`{}`), nil); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if got := m.snapshot(); len(got) != 0 {
		t.Fatalf("calls without a task id were counted: %+v", got)
	}
	ri := RunInfo{TaskID: 8, ExplorationID: 2, IntentID: 5}
	if _, err := g.Call(WithRunInfo(context.Background(), ri), json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if got := m.snapshot(); len(got) != 1 || got[0].ri != ri || got[0].name != "probe" {
		t.Fatalf("task call = %+v, want one call of probe with %+v", got, ri)
	}
}

// AugmentTools wraps every tool it returns, so the AugmentTools path counts too.
func TestToolMeterCountsAugmentedTools(t *testing.T) {
	m := installMeter(t)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 4})
	tools, _, cleanup := AugmentTools(ctx, "worker", []actool.CoreTool{okTool("probe")})
	defer cleanup()
	if _, err := tools[0].Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
	if got := m.snapshot(); len(got) != 1 || got[0].name != "probe" || got[0].ri.TaskID != 4 {
		t.Fatalf("augmented tool call = %+v", got)
	}
}

// The agent-side half of the budget API contract: WebFetch (built by attachWebFetchPolicy
// and wrapped with guardPanic) is counted, web_search (run by the SDK itself) is not.
func TestToolMeterCountsWebFetchNotWebSearch(t *testing.T) {
	m := installMeter(t)
	ri := RunInfo{TaskID: 6, ExplorationID: 1}
	runWebFetch(t, ri, "", webFetchCall("http://127.0.0.1:1/x", false))

	p := &scriptedToolProvider{calls: []scriptCall{{Name: "web_search", Input: `{"query":"x"}`}}}
	opts := agentcore.Options{Provider: p, Tools: noTools, EnableWebSearch: true, WebSearchProxy: "http://127.0.0.1:1", PermissionMode: permission.ModeBypass, NonStreaming: true, MaxTurns: 4}
	if _, _, err := captureRun(WithRunInfo(t.Context(), ri), opts, "search", nil); err != nil {
		t.Fatalf("captureRun: %v", err)
	}
	if len(p.Outcomes()) != 1 {
		t.Fatalf("web_search was not issued: %+v", p.Outcomes())
	}
	got := m.snapshot()
	if len(got) != 1 || got[0].name != "WebFetch" || got[0].ri.TaskID != 6 {
		t.Fatalf("counted calls = %+v, want exactly one WebFetch for task 6", got)
	}
}

// The RunInfo each role attaches reaches the tool: planner, worker and main agent calls are
// attributed to their task; the chat assistant has none and is not counted.
func TestToolMeterAttributionPerRole(t *testing.T) {
	m := installMeter(t)
	prev := ToolAugment()
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{okTool("RoleProbe")}, DeferredInfo{}, nil
	})
	t.Cleanup(func() { SetToolAugment(prev) })
	for _, h := range roleHarnesses(t) {
		t.Run(h.role, func(t *testing.T) {
			before := len(m.snapshot())
			p := &scriptedToolProvider{calls: []scriptCall{{Name: "RoleProbe", Input: `{}`}}}
			if err := h.run(t.Context(), p); err != nil {
				t.Fatal(err)
			}
			var mine []meterCall
			for _, c := range m.snapshot()[before:] {
				if c.name == "RoleProbe" {
					mine = append(mine, c)
				}
			}
			if h.role == "chat" {
				if len(mine) != 0 {
					t.Fatalf("chat calls were counted: %+v", mine)
				}
				return
			}
			if len(mine) != 1 || mine[0].ri.TaskID == 0 {
				t.Fatalf("%s: counted calls = %+v, want one with a task id", h.role, mine)
			}
			if h.role == "worker" && mine[0].ri.IntentID != 101 {
				t.Fatalf("worker call intent = %d, want 101", mine[0].ri.IntentID)
			}
		})
	}
}

// toolsRunBySDK maps each SDK option that makes the SDK run (or add) a tool to the tool it
// adds. EnableWebFetch is not excluded: attachWebFetchPolicy clears it and adds the counted,
// policy-checked WebFetch instead. Any other Enable* option set by the planner, worker, main agent or chat
// fails the test until it is classified here and in toolCallsExcluded.
var toolsRunBySDK = map[string]string{
	"EnableWebSearch": "web_search",
	"EnableWebFetch":  "",
}

func TestExcludedToolsMatchSDKOptions(t *testing.T) {
	var fromSource []string
	for _, file := range []string{"planner.go", "worker.go", "mainagent.go", "chat.go"} {
		f, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		ast.Inspect(f, func(n ast.Node) bool {
			kv, ok := n.(*ast.KeyValueExpr)
			if !ok {
				return true
			}
			key, ok := kv.Key.(*ast.Ident)
			if !ok || !strings.HasPrefix(key.Name, "Enable") {
				return true
			}
			tool, known := toolsRunBySDK[key.Name]
			if !known {
				t.Errorf("%s sets SDK option %s: classify it in toolsRunBySDK and toolCallsExcluded", file, key.Name)
				return true
			}
			found++
			if tool != "" {
				fromSource = append(fromSource, tool)
			}
			return true
		})
		if found == 0 {
			t.Errorf("%s sets no Enable* SDK option: the check reads the wrong place", file)
		}
	}
	slices.Sort(fromSource)
	fromSource = slices.Compact(fromSource)
	want := ToolCallsExcluded()
	slices.Sort(want)
	if !slices.Equal(fromSource, want) {
		t.Fatalf("tools run by the SDK options of the planner, worker, main agent and chat = %v, ToolCallsExcluded = %v", fromSource, want)
	}
	if !slices.Contains(want, "web_search") {
		t.Fatal("web_search must be excluded")
	}
}

// reqLog records the bytes of every request that reaches the provider (system text, messages, tool
// list and the other request fields as the request marshals), then hands it to the scripted provider.
type reqLog struct {
	*scriptedToolProvider
	rmu  sync.Mutex
	reqs [][]byte
}

func (r *reqLog) note(t *testing.T, req llm.CompletionRequest) {
	b, err := json.Marshal(req)
	if err != nil {
		t.Errorf("marshal request: %v", err)
	}
	b = maskNonces(b)
	r.rmu.Lock()
	r.reqs = append(r.reqs, b)
	r.rmu.Unlock()
}

type reqLogProvider struct {
	t *testing.T
	*reqLog
}

func (r reqLogProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	r.note(r.t, req)
	return r.scriptedToolProvider.Complete(ctx, req)
}

func (r reqLogProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	r.note(r.t, req)
	return r.scriptedToolProvider.Stream(ctx, req)
}

var nonceRe = regexp.MustCompile(`(?:nonce is|UNTRUSTED_OUTPUT) ([0-9a-f]{16,64})`)

// maskNonces replaces the random nonces of the data envelope and of the untrusted-output frame, everywhere
// they occur, by a fixed word: it is the only part of a request that differs between two runs of the same fixture.
func maskNonces(b []byte) []byte {
	for _, m := range nonceRe.FindAllSubmatch(b, -1) {
		b = bytes.ReplaceAll(b, m[1], []byte("NONCE"))
	}
	return b
}

func around(b []byte, at int) []byte {
	return b[max(0, at-60):min(len(b), at+60)]
}

// With the tool-call hook and the usage hook installed (observe mode) the model must receive exactly what
// it receives without them: the request bytes of every turn, the offered tool list and the turn limit. The
// turn limit is seen through the number of requests a script that never stops can make.
func TestBudgetObserveKeepsPromptBytes(t *testing.T) {
	prev := ToolAugment()
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{okTool("ObserveProbe")}, DeferredInfo{}, nil
	})
	t.Cleanup(func() { SetToolAugment(prev) })
	script := make([]scriptCall, 12)
	for i := range script {
		script[i] = scriptCall{Name: "ObserveProbe", Input: `{}`}
	}
	type outcome struct {
		reqs  [][]byte
		tools []string
	}
	for _, h := range roleHarnesses(t) {
		if h.role != "planner" && h.role != "worker" {
			continue
		}
		run := func(hooked bool) outcome {
			var toolCalls, usageCalls atomic.Int64
			if hooked {
				SetToolCallHook(func(RunInfo, string) { toolCalls.Add(1) })
				llmrec.SetUsageHook(func(db.LLMUsage) { usageCalls.Add(1) })
			}
			defer SetToolCallHook(nil)
			defer llmrec.SetUsageHook(nil)
			rl := &reqLog{scriptedToolProvider: &scriptedToolProvider{calls: script}}
			prov := llmrec.Wrap(reqLogProvider{t, rl}, nil, "m", "p", "", "", func() bool { return false })
			if err := h.run(WithRunInfo(t.Context(), RunInfo{TaskID: 7, ExplorationID: 1, IntentID: 101}), prov); err != nil {
				t.Fatalf("%s hooked=%v: %v", h.role, hooked, err)
			}
			if hooked && (toolCalls.Load() == 0 || usageCalls.Load() == 0) {
				t.Fatalf("%s: hooks were not exercised (tool calls %d, usage calls %d)", h.role, toolCalls.Load(), usageCalls.Load())
			}
			return outcome{rl.reqs, rl.ToolNames()}
		}
		t.Run(h.role, func(t *testing.T) {
			off, on := run(false), run(true)
			if len(off.reqs) < 2 {
				t.Fatalf("only %d requests: the script did not run", len(off.reqs))
			}
			if len(on.reqs) != len(off.reqs) {
				t.Fatalf("requests (turn limit): %d with hooks, %d without", len(on.reqs), len(off.reqs))
			}
			if !slices.Equal(on.tools, off.tools) {
				t.Fatalf("tool lists differ:\nhooked %v\nplain  %v", on.tools, off.tools)
			}
			for i := range off.reqs {
				if !bytes.Equal(on.reqs[i], off.reqs[i]) {
					at := 0
					for at < len(on.reqs[i]) && at < len(off.reqs[i]) && on.reqs[i][at] == off.reqs[i][at] {
						at++
					}
					t.Fatalf("request %d differs between modes at byte %d (hooked %d bytes, plain %d):\nhooked ...%s\nplain  ...%s", i, at, len(on.reqs[i]), len(off.reqs[i]), around(on.reqs[i], at), around(off.reqs[i], at))
				}
			}
		})
	}
}

func BenchmarkToolMeter(b *testing.B) {
	SetToolCallHook(func(RunInfo, string) {})
	defer SetToolCallHook(nil)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 1})
	b.ReportAllocs()
	for range b.N {
		meterToolCall(ctx, "probe")
	}
}
