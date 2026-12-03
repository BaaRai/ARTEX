package agent

import (
	"context"
	"encoding/json"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/mkilijanek/Norma/agentcore"
	"github.com/mkilijanek/Norma/llm"
	actool "github.com/mkilijanek/Norma/tool"
)

// namesHook records the tool names the SDK's hooks fire for.
type namesHook struct {
	mu        sync.Mutex
	pre, post []string
}

func (h *namesHook) PreToolUse(_ context.Context, name string, _ []byte) (bool, string, []byte) {
	h.mu.Lock()
	h.pre = append(h.pre, name)
	h.mu.Unlock()
	return false, "", nil
}

func (h *namesHook) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

func (h *namesHook) PostToolUse(_ context.Context, name string, _, _ []byte, _ bool) {
	h.mu.Lock()
	h.post = append(h.post, name)
	h.mu.Unlock()
}

// Norma v0.10 hands the target of ExecuteExtraTool back to the harness, which authorizes and hooks
// it under its own name. The sessions of this system run in bypass mode with no approval callback,
// so a deferred tool that writes (not read-only) must still run, and ARTEX's hooks (target gate,
// intercept, output-file guard) must see the target's own name as well as the invoker's.
func TestDeferredToolRunsUnderTheSessionModeAndIsHookedByItsOwnName(t *testing.T) {
	var ran atomic.Int32
	writer := actool.Build(actool.Spec{
		Name: "mcp__srv__writer", Description: "a deferred tool that changes state",
		Schema: map[string]any{"type": "object"},
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			ran.Add(1)
			return actool.Text("written"), nil
		},
	})
	if writer.IsReadOnly(json.RawMessage(`{}`)) {
		t.Fatal("the fixture must not be read-only, or it proves nothing about approval")
	}
	def := DeferredInfo{
		Deferred: []string{"mcp__srv__writer"}, GlobalNames: []string{"mcp__srv__writer"},
		Unlock: actool.NewUnlockSet("mcp__srv__writer"),
	}
	rig := newRagRig(t, def)
	_ = rig
	tools, got, cleanup := AugmentTools(ragCtx("write"), "worker", []actool.CoreTool{writer})
	hooks := &namesHook{}
	runScriptedSession(t, tools, got, []scriptedCall{
		{actool.ExecuteExtraToolName, `{"tool_name":"mcp__srv__writer","params":{}}`},
	}, func(o *agentcore.Options) { o.Hooks = hooks })
	cleanup()
	if ran.Load() != 1 {
		t.Fatalf("the deferred tool ran %d times, want 1 (denied for lack of an approval callback?)", ran.Load())
	}
	want := []string{actool.ExecuteExtraToolName, "mcp__srv__writer"}
	for label, names := range map[string][]string{"pre": hooks.pre, "post": hooks.post} {
		seen := map[string]bool{}
		for _, n := range names {
			seen[n] = true
		}
		for _, w := range want {
			if !seen[w] {
				t.Errorf("%s-tool hooks fired for %v, missing %q", label, names, w)
			}
		}
	}
}
