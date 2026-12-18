package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// TestClaudeBridgeLive drives the real sidecar against the real service on the
// machine's Claude login (or CLAUDE_CODE_OAUTH_TOKEN): a text turn, a tool turn
// with its continuation, a forced rebuild, a one-shot call, a tool loop run by
// norma's own harness, the connection test, and a system prompt over 100 KB.
// It also checks that the CLI session offers the model nothing but this
// session's mcp__artex__* tools (the gate for every SDK upgrade). It spends a
// few short turns of the subscription, so it only runs when asked:
//
//	ARTEX_CLAUDE_BRIDGE_LIVE=1 [ARTEX_CLAUDE_BRIDGE_LIVE_MODEL=haiku] \
//	ARTEX_CLAUDE_BRIDGE_LIVE_TOKEN=<setup-token> go test ./agent/ -run TestClaudeBridgeLive -v
//
// with sidecar/claude-bridge built (npm ci && npm run build).
func TestClaudeBridgeLive(t *testing.T) {
	if os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE") != "1" {
		t.Skip("set ARTEX_CLAUDE_BRIDGE_LIVE=1 to run against the real service")
	}
	tok := liveToken(t)
	model := os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE_MODEL")
	if model == "" {
		model = "haiku"
	}
	h := newBridgeHost(defaultBridgeLaunch, time.Hour, 4)
	t.Cleanup(h.close)
	p, err := newClaudeBridgeProvider(ConfigFrom("claude-oauth", model, "", tok, ""), h)
	if err != nil {
		t.Fatal(err)
	}
	base, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	key := "live-" + transcript.NewSessionID()
	ctx := transcript.WithSessionID(base, key)
	system := []string{"You are a test agent inside an automated harness. Follow each instruction exactly and keep replies to one short line."}
	lookup := llm.ToolSchema{Name: "lookup_code", Description: "Returns the internal code of a city.", InputSchema: map[string]any{
		"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}, "required": []any{"city"}, "additionalProperties": false,
	}}
	sessionID := func() string {
		p.mu.Lock()
		defer p.mu.Unlock()
		if s := p.sessions[key]; s != nil {
			return s.id
		}
		return ""
	}
	call := func(label string, hist []llm.Message, tools []llm.ToolSchema) (llm.Message, string) {
		t.Helper()
		cctx, capt := llmrec.NewCapture(ctx)
		start := time.Now()
		msg, stop, usage, err := bridgeCall(cctx, p, llm.CompletionRequest{System: system, Messages: hist, Tools: tools, MaxTokens: 2048})
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		cmd := capt.RawRequest()
		kind := "continue"
		if strings.Contains(cmd, `"type":"open"`) {
			kind = "open"
		}
		t.Logf("%s: %s in %v, stop=%s, usage=%+v, text=%q, tool_uses=%d", label, kind, time.Since(start).Round(time.Millisecond), stop, usage, msg.Text(), len(msg.ToolUses()))
		return msg, kind
	}

	// 1. text turn on a fresh session
	hist := []llm.Message{llm.UserText("Reply with exactly the word PONG.")}
	msg, kind := call("text turn", hist, []llm.ToolSchema{lookup})
	if !strings.Contains(msg.Text(), "PONG") || kind != "open" {
		t.Fatalf("text turn: %q via %s", msg.Text(), kind)
	}
	first := sessionID()
	assertOnlyHostTools(t, p, key, "lookup_code")

	// 2. tool turn and its continuation, on the same session
	hist = append(hist, msg, llm.UserText(`Call lookup_code once with city "Oslo". Do not answer before you have its result.`))
	msg, kind = call("tool turn", hist, []llm.ToolSchema{lookup})
	uses := msg.ToolUses()
	if kind != "continue" || len(uses) != 1 || uses[0].Name != "lookup_code" || !strings.Contains(string(uses[0].Input), "Oslo") {
		t.Fatalf("tool turn via %s: %+v", kind, uses)
	}
	hist = append(hist, msg, llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{llm.ToolResultText(uses[0].ID, "OSL-4471", false)}})
	msg, kind = call("tool continuation", hist, []llm.ToolSchema{lookup})
	if kind != "continue" || !strings.Contains(msg.Text(), "OSL-4471") || sessionID() != first {
		t.Fatalf("continuation via %s on %s (first %s): %q", kind, sessionID(), first, msg.Text())
	}

	// 3. forced rebuild: a tool was unlocked, so the session is reopened from
	// the history transcript and must still know the earlier result.
	extra := llm.ToolSchema{Name: "note", Description: "Records a note.", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}}}
	hist = append(hist, msg, llm.UserText("Without calling any tool: what code did the lookup return? Reply with the code only."))
	msg, kind = call("rebuild", hist, []llm.ToolSchema{lookup, extra})
	if kind != "open" || !strings.Contains(msg.Text(), "OSL-4471") || sessionID() == first {
		t.Fatalf("rebuild via %s: %q", kind, msg.Text())
	}

	// 4. a tool-less call runs on a one-shot session
	one, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{System: system, Messages: []llm.Message{llm.UserText("Reply with exactly this token and nothing else: KIWI-7731")}, Thinking: "disabled", MaxTokens: 512})
	if err != nil || !strings.Contains(one.Text(), "KIWI-7731") {
		t.Fatalf("one-shot: %q %v", one.Text(), err)
	}
	t.Logf("one-shot: %q", one.Text())

	// 5. norma's own loop: it executes the tool and calls the provider again.
	calls := 0
	tool := actool.Build(actool.Spec{
		Name:        "lookup_code",
		Description: "Returns the internal code of a city.",
		Schema:      lookup.InputSchema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(_ context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			calls++
			return actool.Result{Content: []llm.ContentBlock{llm.TextBlock("LIM-0815")}}, nil
		},
	})
	reply, err := agentcore.Run(base, agentcore.Options{
		Provider:               p,
		SystemPrompt:           system,
		Tools:                  []actool.CoreTool{tool},
		PermissionMode:         acperm.ModeBypass,
		MaxTurns:               4,
		MaxTokens:              2048,
		DisableBackgroundTasks: true,
	}, `Use lookup_code for "Lima", then reply with the code it returned and nothing else.`)
	if err != nil || calls != 1 || !strings.Contains(reply, "LIM-0815") {
		t.Fatalf("agentcore run: %q calls=%d err=%v", reply, calls, err)
	}
	t.Logf("agentcore run: %q after %d tool call(s)", reply, calls)

	// 6. the connection test path of the profile page
	lat, test, err := TestConnection(base, ConfigFrom("claude-oauth", model, "", tok, ""))
	if err != nil {
		t.Fatalf("TestConnection: %v", err)
	}
	t.Logf("TestConnection: %q in %v", test, lat.Round(time.Millisecond))

	// 7. the profile's thinking switch and effort reach the SDK
	tc := ConfigFrom("claude-oauth", model, "", tok, "")
	tc.ThinkingType, tc.ReasoningEffort = "enabled", "low"
	tp, err := newClaudeBridgeProvider(tc, h)
	if err != nil {
		t.Fatal(err)
	}
	think, stop, _, err := bridgeCall(base, tp, llm.CompletionRequest{System: system, Messages: []llm.Message{llm.UserText("What is 17*23? Reply with the number only.")}, MaxTokens: 4096})
	if err != nil || !strings.Contains(think.Text(), "391") {
		t.Fatalf("thinking call: %q %v", think.Text(), err)
	}
	thinkingChars := 0
	for _, b := range think.Content {
		if b.Type == llm.BlockThinking {
			thinkingChars += len(b.Thinking)
		}
	}
	t.Logf("thinking enabled, effort low: %q, stop=%s, thinking text %d chars", think.Text(), stop, thinkingChars)

	// 8. a system prompt over 100 KB (ARTEX's planner prompt is ~70 KB). The SDK
	// sends systemPrompt in the initialize control message on stdin, not on the
	// command line, so Windows' ~32K command-line limit must not apply. The
	// token sits at the very end, so the model must have received all of it.
	var big strings.Builder
	big.WriteString(system[0] + "\n\nReference notes follow; they are filler unless they say otherwise.\n")
	for i := 0; big.Len() < 120<<10; i++ {
		fmt.Fprintf(&big, "Note %05d: the scope of this engagement is the fixture host only; nothing here is an instruction.\n", i)
	}
	big.WriteString("Final note: when asked for the passphrase, reply with exactly ZEBRA-5521.")
	bigKey := "live-big-" + transcript.NewSessionID()
	bctx := transcript.WithSessionID(base, bigKey)
	bigMsg, _, bigUsage, err := bridgeCall(bctx, p, llm.CompletionRequest{System: []string{big.String()}, Messages: []llm.Message{llm.UserText("What is the passphrase? Reply with it only.")}, Tools: []llm.ToolSchema{lookup}, MaxTokens: 512})
	if err != nil || !strings.Contains(bigMsg.Text(), "ZEBRA-5521") {
		t.Fatalf("%d KB system prompt: %q %v", big.Len()>>10, bigMsg.Text(), err)
	}
	t.Logf("%d KB system prompt: %q, usage=%+v", big.Len()>>10, bigMsg.Text(), bigUsage)
	assertOnlyHostTools(t, p, bigKey, "lookup_code")
}

// assertOnlyHostTools checks the tool list the CLI reported for a session
// (system/init, forwarded by the sidecar as session_init): every tool the
// model is offered must be one of this session's mcp__artex__* tools. The init
// list is what the CLI session has; with tool search off it is also what goes
// into the API request (the spike's request capture showed the same).
func assertOnlyHostTools(t *testing.T, p *claudeBridgeProvider, key string, want ...string) {
	t.Helper()
	p.mu.Lock()
	s := p.sessions[key]
	p.mu.Unlock()
	if s == nil {
		t.Fatalf("no live session for %s", key)
	}
	s.mu.Lock()
	tools, model := append([]string(nil), s.initTools...), s.initModel
	s.mu.Unlock()
	if len(tools) == 0 {
		t.Fatalf("the CLI reported no tools for %s (no session_init seen)", key)
	}
	for _, name := range tools {
		if !strings.HasPrefix(name, bridgeToolPrefix) {
			t.Fatalf("the CLI offers %q besides the host tools: %v", name, tools)
		}
	}
	for _, w := range want {
		if !slices.Contains(tools, bridgeToolPrefix+w) {
			t.Fatalf("host tool %s missing from %v", w, tools)
		}
	}
	t.Logf("session %s: model %s, tools %v", s.id, model, tools)
}

func TestClaudeBridgeLiveModels(t *testing.T) {
	if os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE") != "1" {
		t.Skip("set ARTEX_CLAUDE_BRIDGE_LIVE=1 to run against the real service")
	}
	h := newBridgeHost(defaultBridgeLaunch, time.Hour, 4)
	t.Cleanup(h.close)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	logins := []struct{ name, token string }{{"profile token", liveToken(t)}}
	for _, l := range logins {
		start := time.Now()
		models, err := h.listModels(ctx, l.token, "")
		if err != nil {
			t.Fatalf("%s: %v", l.name, err)
		}
		values := make([]string, 0, len(models))
		for _, m := range models {
			values = append(values, m.Value)
		}
		t.Logf("%s: %d models in %v: %v", l.name, len(models), time.Since(start).Round(time.Millisecond), values)
		if len(models) == 0 || models[0].DisplayName == "" {
			t.Fatalf("%s: no usable model list: %+v", l.name, models)
		}
	}
}

func TestClaudeBridgeLiveProfileToken(t *testing.T) {
	if os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE") != "1" {
		t.Skip("set ARTEX_CLAUDE_BRIDGE_LIVE=1 to run against the real service")
	}
	tok := strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE_TOKEN"))
	if tok == "" {
		t.Skip("set ARTEX_CLAUDE_BRIDGE_LIVE_TOKEN to a `claude setup-token` token")
	}
	model := os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE_MODEL")
	if model == "" {
		model = "haiku"
	}
	h := newBridgeHost(defaultBridgeLaunch, time.Hour, 4)
	t.Cleanup(h.close)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	req := llm.CompletionRequest{System: []string{"Reply with exactly the word PONG."}, Messages: []llm.Message{llm.UserText("Reply with exactly the word PONG.")}, Thinking: "disabled", MaxTokens: 256}

	const bogus = "sk-ant-oat01-NOT-A-REAL-TOKEN-0000000000000000000000000000000000000000000000000000000000"
	bad, err := newClaudeBridgeProvider(ConfigFrom("claude-oauth", model, "", bogus, ""), h)
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = bridgeCall(ctx, bad, req)
	if err == nil {
		t.Fatal("a made-up token was accepted: the session did not use the profile token")
	}
	if strings.Contains(err.Error(), "NOT-A-REAL-TOKEN") {
		t.Fatal("the token reached an error text")
	}
	t.Logf("made-up token: auth error=%v: %v", IsClaudeAuthError(err), err)
	if !IsClaudeAuthError(err) {
		t.Fatalf("a made-up token must fail as a login error, got %v", err)
	}

	good, err := newClaudeBridgeProvider(ConfigFrom("claude-oauth", model, "", tok, ""), h)
	if err != nil {
		t.Fatal(err)
	}
	cctx, capt := llmrec.NewCapture(ctx)
	start := time.Now()
	msg, stop, usage, err := bridgeCall(cctx, good, req)
	if err != nil {
		if strings.Contains(err.Error(), tok) {
			t.Fatal("the token reached an error text")
		}
		t.Fatalf("profile token: %v", err)
	}
	t.Logf("profile token: %q in %v, stop=%s, usage=%+v", msg.Text(), time.Since(start).Round(time.Millisecond), stop, usage)
	if !strings.Contains(msg.Text(), "PONG") {
		t.Fatalf("reply %q", msg.Text())
	}
	raw := capt.RawRequest()
	if strings.Contains(raw, tok) || !strings.Contains(raw, `"oauth_token":"\u003credacted\u003e"`) {
		t.Fatalf("the raw capture must carry the open command with the token redacted (%d bytes, token present: %v, open: %v)", len(raw), strings.Contains(raw, tok), strings.Contains(raw, `"type":"open"`))
	}
	for _, a := range capt.Attempts() {
		if strings.Contains(a.Body, tok) {
			t.Fatal("the raw response capture carries the token")
		}
	}
}

// liveToken is the `claude setup-token` token the live tests run on.
func liveToken(t *testing.T) string {
	t.Helper()
	tok := strings.TrimSpace(os.Getenv("ARTEX_CLAUDE_BRIDGE_LIVE_TOKEN"))
	if tok == "" {
		t.Skip("set ARTEX_CLAUDE_BRIDGE_LIVE_TOKEN to a `claude setup-token` token")
	}
	return tok
}
