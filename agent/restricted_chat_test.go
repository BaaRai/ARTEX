package agent

import (
	"context"
	"encoding/json"
	"iter"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
)

// toolListRecorder is a scripted provider that answers with one text and records the tool names of every request.
type toolListRecorder struct {
	mu    sync.Mutex
	tools [][]string
	sys   []string
}

func (r *toolListRecorder) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	names := make([]string, 0, len(req.Tools))
	for _, t := range req.Tools {
		names = append(names, t.Name)
	}
	sort.Strings(names)
	r.mu.Lock()
	r.tools = append(r.tools, names)
	r.sys = append(r.sys, strings.Join(req.System, "\n"))
	r.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "done"}, nil) {
			yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil)
		}
	}
}

func (r *toolListRecorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range r.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

func (r *toolListRecorder) first(t *testing.T) []string {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.tools) == 0 {
		t.Fatal("the provider was never called")
	}
	return r.tools[0]
}

func stubTool(name string) actool.CoreTool {
	return readTool(name, "stub "+name, map[string]any{"type": "object", "properties": map[string]any{}}, func(context.Context, json.RawMessage) (actool.Result, error) {
		return actool.Text("ok"), nil
	})
}

var restrictedAllow = []string{"alpha_tool", "beta_tool"}

func withRestrictedProfile(t *testing.T, key string, tools func() []actool.CoreTool) {
	t.Helper()
	SetRestrictedToolProfile(key, &RestrictedProfile{Tools: tools, Allow: restrictedAllow, DefaultPrompt: "You are a restricted test agent."})
	t.Cleanup(func() { SetRestrictedToolProfile(key, nil) })
}

func restrictedTestTools() []actool.CoreTool {
	return []actool.CoreTool{stubTool("alpha_tool"), stubTool("beta_tool")}
}

// The model of a restricted agent receives exactly the allow list, whatever a visibility hook, a tools-table
// override, a prompt override or a web search flag says. A control on an ordinary key in the same harness proves
// the same capture sees the shell and WebFetch there.
func TestRestrictedProfileToolListIsExactlyTheAllowList(t *testing.T) {
	const key = "restricted-fixture"
	withRestrictedProfile(t, key, restrictedTestTools)

	oldAugment, oldResolve, oldPrompt := ToolAugment(), ToolResolve(), PromptOverride()
	t.Cleanup(func() { SetToolAugment(oldAugment); SetToolResolve(oldResolve); SetPromptOverride(oldPrompt) })
	// Negative controls: a skill-like tool, an MCP-like tool and a host tool made visible to every key, a resolve
	// hook that would add a binding, and a prompt override.
	SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{stubTool("Skill"), stubTool("mcp__lab__scan"), stubTool("custom_host_tool"), stubTool("Bash")}, DeferredInfo{Deferred: []string{"mcp__lab__scan"}}, func() {}
	})
	SetToolResolve(func(_ context.Context, _ string, in []actool.CoreTool) []actool.CoreTool {
		return append(in, stubTool("bound_tool"))
	})
	SetPromptOverride(func(string) (string, bool) { return "Edited prompt body.", true })

	rec := &toolListRecorder{}
	chat := NewChatAgent(rec, "fixture", t.TempDir(), nil, 100000)
	// webSearch=true: the agent row's flag must not enable web_search for a restricted key.
	if _, err := chat.Chat(t.Context(), key, "conv-restricted", "hello", 2, 0, true, nil); err != nil {
		t.Fatal(err)
	}
	if got := rec.first(t); !slices.Equal(got, restrictedAllow) {
		t.Fatalf("the model received %v, want exactly %v", got, restrictedAllow)
	}
	if sys := rec.sys[0]; !strings.Contains(sys, "Edited prompt body.") || !strings.Contains(sys, untrustedContentInstructions) {
		t.Fatalf("prompt: the editable body and the code-owned tail are both expected; got %q", sys)
	}
	if strings.Contains(rec.sys[0], "File output rules") {
		t.Fatal("a restricted agent has no file tool, so the working-directory note must not be in its prompt")
	}

	// Positive control: an ordinary chat key in the same harness gets the shell, the file tools and WebFetch, and the
	// visibility hook's tools.
	ord := &toolListRecorder{}
	if _, err := NewChatAgent(ord, "fixture", t.TempDir(), nil, 100000).Chat(t.Context(), "assistant", "conv-ordinary", "hello", 2, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	have := ord.first(t)
	for _, want := range []string{"Bash", "Read", "Write", "Edit", "WebFetch", "Skill", "custom_host_tool"} {
		if !slices.Contains(have, want) {
			t.Errorf("control: an ordinary chat key should see %s, got %v", want, have)
		}
	}
}

// A binding changed between two turns cannot add a tool: every turn assembles the list again from the profile.
func TestRestrictedProfileHoldsOnEveryTurn(t *testing.T) {
	const key = "restricted-fixture-turns"
	withRestrictedProfile(t, key, restrictedTestTools)
	oldAugment := ToolAugment()
	t.Cleanup(func() { SetToolAugment(oldAugment) })
	rec := &toolListRecorder{}
	chat := NewChatAgent(rec, "fixture", t.TempDir(), nil, 100000)
	for turn := range 3 {
		if turn == 1 {
			SetToolAugment(func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
				return []actool.CoreTool{stubTool("Bash"), stubTool("WebSearch")}, DeferredInfo{}, func() {}
			})
		}
		if _, err := chat.Chat(t.Context(), key, "conv-turns", "again", 2, 0, true, nil); err != nil {
			t.Fatal(err)
		}
	}
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.tools) != 3 {
		t.Fatalf("calls: %d", len(rec.tools))
	}
	for i, got := range rec.tools {
		if !slices.Equal(got, restrictedAllow) {
			t.Errorf("turn %d: the model received %v", i, got)
		}
	}
}

// A profile whose tool list is not the allow list (a tool added by mistake, or one missing) aborts the turn before
// the model is called.
func TestRestrictedProfileRefusesAWrongToolList(t *testing.T) {
	for name, tools := range map[string]func() []actool.CoreTool{
		"extra":   func() []actool.CoreTool { return append(restrictedTestTools(), stubTool("Bash")) },
		"missing": func() []actool.CoreTool { return restrictedTestTools()[:1] },
		"empty":   func() []actool.CoreTool { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			const key = "restricted-fixture-wrong"
			withRestrictedProfile(t, key, tools)
			rec := &toolListRecorder{}
			_, err := NewChatAgent(rec, "fixture", t.TempDir(), nil, 100000).Chat(t.Context(), key, "conv-wrong", "hello", 2, 0, false, nil)
			if err == nil {
				t.Fatal("the turn must be refused")
			}
			if len(rec.tools) != 0 {
				t.Fatalf("the model was called with %v", rec.tools)
			}
		})
	}
}

// newSession is the one place a session is built; for a restricted session it refuses every option that makes the
// SDK add a tool of its own, even with a correct name list.
func TestNewSessionRefusesToolAddingOptionsForARestrictedSession(t *testing.T) {
	good := func() agentcore.Options {
		return agentcore.Options{Provider: &toolListRecorder{}, Tools: restrictedTestTools(), DisableBackgroundTasks: true}
	}
	if s, closeSession, err := newSession(t.Context(), good(), SessionInfo{Kind: "chat", ID: "x", ToolAllow: restrictedAllow}); err != nil {
		t.Fatalf("a correct restricted session was refused: %v", err)
	} else {
		_ = s
		closeSession()
	}
	for name, mutate := range map[string]func(*agentcore.Options){
		"web search":       func(o *agentcore.Options) { o.EnableWebSearch = true },
		"todos":            func(o *agentcore.Options) { o.Todos = actool.NewTodoStore() },
		"background tools": func(o *agentcore.Options) { o.DisableBackgroundTasks = false },
		"deferred tools":   func(o *agentcore.Options) { o.DeferredTools = []string{"mcp__x__y"} },
		"unlock set":       func(o *agentcore.Options) { o.UnlockSet = actool.NewUnlockSet("mcp__x__y") },
		"an extra tool":    func(o *agentcore.Options) { o.Tools = append(o.Tools, stubTool("Bash")) },
		"a missing tool":   func(o *agentcore.Options) { o.Tools = o.Tools[:1] },
		"a nil tool list":  func(o *agentcore.Options) { o.Tools = nil },
		"a duplicate": func(o *agentcore.Options) {
			o.Tools = []actool.CoreTool{stubTool("alpha_tool"), stubTool("alpha_tool")}
		},
		"the SDK's WebFetch": func(o *agentcore.Options) { o.EnableWebFetch = true },
	} {
		t.Run(name, func(t *testing.T) {
			o := good()
			mutate(&o)
			s, closeSession, err := newSession(t.Context(), o, SessionInfo{Kind: "chat", ID: "x", ToolAllow: restrictedAllow})
			if err == nil {
				closeSession()
				t.Fatalf("session built: %v", s != nil)
			}
		})
	}
}

func TestRestrictedProfileRegistry(t *testing.T) {
	const key = "restricted-fixture-registry"
	if HasRestrictedToolProfile(key) {
		t.Fatal("no profile expected")
	}
	withRestrictedProfile(t, key, restrictedTestTools)
	if !HasRestrictedToolProfile(key) {
		t.Fatal("profile expected")
	}
	if HasRestrictedToolProfile("assistant") {
		t.Fatal("an ordinary key has no profile")
	}
}
