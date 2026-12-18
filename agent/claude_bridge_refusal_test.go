package agent

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// Refusal fallback (design doc 7.1): a refused turn moves the conversation to
// claudeRefusalFallback (claude-opus-5) in the same profile. The fake sidecar's refuse* directives refuse only on the model they
// name, so a call that reaches the fallback model is answered "on <model>".

func newRefusalProvider(t *testing.T, h *bridgeHost, model string) *claudeBridgeProvider {
	t.Helper()
	p, err := newClaudeBridgeProvider(ConfigFrom("claude-oauth", model, "", fakeProfileToken, ""), h)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// directiveName is a fake-sidecar directive without its argument.
func directiveName(d string) string {
	name, _, _ := strings.Cut(d, ":")
	return name
}

func captureBridgeLogs(t *testing.T) *recordCaptureHandler {
	t.Helper()
	handler := &recordCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })
	return handler
}

func bridgeLogs(h *recordCaptureHandler, msg string) []slog.Record {
	var out []slog.Record
	for _, r := range h.snapshot() {
		if r.Message == msg {
			out = append(out, r)
		}
	}
	return out
}

func opensOf(cmds []fakeBridgeCmd) []fakeBridgeCmd {
	var out []fakeBridgeCmd
	for _, c := range cmds {
		if c.Type == "open" {
			out = append(out, c)
		}
	}
	return out
}

func TestSameBridgeModel(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"claude-opus-5", "claude-opus-5", true},
		{" Claude-Opus-5[1m]", "claude-opus-5", true},
		{"claude-opus-5-20261101", "claude-opus-5", true},
		{"claude-opus-5-5", "claude-opus-5", false},
		{"opus", "claude-opus-5", false},
		{"sonnet", "claude-opus-5", false},
	} {
		if got := sameBridgeModel(c.a, c.b); got != c.same {
			t.Errorf("sameBridgeModel(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

// A refusal before any output (with or without the reply's message_start)
// switches in place: the caller gets the fallback model's answer and never the
// refusal. Only the model changes, the history is replayed, the switch is
// logged, and the key stays on the fallback model for its later calls.
func TestClaudeBridgeRefusalSwitchesInPlace(t *testing.T) {
	for _, directive := range []string{"refuse:opus", "refusestart:opus"} {
		t.Run(directiveName(directive), func(t *testing.T) {
			logs := captureBridgeLogs(t)
			h, logPath := newFakeBridgeHost(t, time.Hour)
			p := newRefusalProvider(t, h, "") // the profile default, opus
			key := "exp1-worker-" + directiveName(directive)
			ctx := transcript.WithSessionID(context.Background(), key)
			tools := []llm.ToolSchema{bridgeLookupTool}
			hist := []llm.Message{llm.UserText(directive)}
			msg, stop, _, err := bridgeCall(ctx, p, llm.CompletionRequest{System: []string{"sys"}, Messages: hist, Tools: tools, MaxTokens: 1000})
			if err != nil || msg.Text() != "on claude-opus-5" || stop != "end_turn" {
				t.Fatalf("%q %q %v", msg.Text(), stop, err)
			}
			cmds := fakeBridgeCommands(t, logPath)
			if commandTypes(cmds) != "open,open" {
				t.Fatalf("commands %s", commandTypes(cmds))
			}
			first, second := cmds[0].Options, cmds[1].Options
			if first.Model != "opus" || second.Model != "claude-opus-5" {
				t.Fatalf("models %q then %q", first.Model, second.Model)
			}
			first.Model, second.Model = "", ""
			if !reflect.DeepEqual(first, second) {
				t.Fatalf("only the model may change:\n%+v\n%+v", first, second)
			}
			if !reflect.DeepEqual(cmds[0].Prompt, cmds[1].Prompt) {
				t.Fatalf("the history must be replayed as it was: %+v / %+v", cmds[0].Prompt, cmds[1].Prompt)
			}
			fb := bridgeLogs(logs, "[claude-bridge] refusal fallback")
			if len(fb) != 1 || fb[0].Level != slog.LevelInfo || attrOf(fb[0], "key") != key || attrOf(fb[0], "from") != "opus" ||
				attrOf(fb[0], "to") != "claude-opus-5" || attrOf(fb[0], "category") != "cyber" {
				t.Fatalf("refusal fallback log %+v", fb)
			}
			rb := bridgeLogs(logs, "[claude-bridge] rebuilding session")
			if len(rb) != 1 || !strings.Contains(attrOf(rb[0], "reason"), "refusal fallback") || !strings.Contains(attrOf(rb[0], "reason"), "category cyber") {
				t.Fatalf("rebuild log %+v", rb)
			}
			closed := bridgeLogs(logs, "[claude-bridge] session closed")
			if len(closed) != 1 || attrOf(closed[0], "reason") != "turn failed: refusal" || attrOf(closed[0], "demoted") != "false" || attrOf(closed[0], "model") != "opus" {
				t.Fatalf("close log of the refused session %+v", closed)
			}
			// Sticky: the next message continues the fallback session instead of
			// rebuilding back onto the profile's model.
			hist = append(hist, msg, llm.UserText("say:next"))
			if m2, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{System: []string{"sys"}, Messages: hist, Tools: tools, MaxTokens: 1000}); err != nil || m2.Text() != "next" {
				t.Fatalf("%q %v", m2.Text(), err)
			}
			if got := commandTypes(fakeBridgeCommands(t, logPath)); got != "open,open,continue" {
				t.Fatalf("commands %s", got)
			}
			p.mu.Lock()
			s := p.sessions[key]
			p.mu.Unlock()
			if s == nil || !s.demoted || s.model != "claude-opus-5" {
				t.Fatalf("session %+v", s)
			}
		})
	}
}

// A refusal after output reached the caller cannot be retried in place: the
// call fails with a pinned error that carries no HTTP status (the upper
// layers' bounded retries reissue it), and the reissued call, and every later
// call under the key, runs on the fallback model.
func TestClaudeBridgeRefusalAfterOutputSticksForTheReissue(t *testing.T) {
	logs := captureBridgeLogs(t)
	h, logPath := newFakeBridgeHost(t, time.Hour)
	p := newRefusalProvider(t, h, "claude-opus-5-5")
	key := "exp1-worker-refuse-mid"
	ctx := transcript.WithSessionID(context.Background(), key)
	tools := []llm.ToolSchema{bridgeLookupTool}
	hist := []llm.Message{llm.UserText("first task"), {Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("noted")}}, llm.UserText("refusemid:claude-opus-5-5")}
	text := ""
	var err error
	for ev, e := range p.Stream(ctx, llm.CompletionRequest{Messages: hist, Tools: tools}) {
		if e != nil {
			err = e
			break
		}
		text += ev.Text
	}
	if text != "Sure, the first step is" || err == nil {
		t.Fatalf("streamed %q, err %v", text, err)
	}
	var re *bridgeRefusalError
	if !llmpool.Pinned(err) || !errors.As(err, &re) || re.category != "cyber" || !strings.Contains(err.Error(), "continues on claude-opus-5") {
		t.Fatalf("err %v", err)
	}
	// server.TestTaskLLMRetriesClaudeRefusal checks the task router and worker
	// rerun against this exact wording (the fake sidecar sends the real
	// sidecar's message).
	if s := err.Error(); s != "claude-oauth: refusal: the model's safeguards stopped this turn (stop_reason refusal, category cyber) (the conversation continues on claude-opus-5)" ||
		strings.Contains(s, "status ") || IsQuotaExhaustedMessage(s) {
		t.Fatalf("a refusal must read as a transient failure to the upper layers: %v", err)
	}
	if got := commandTypes(fakeBridgeCommands(t, logPath)); got != "open" {
		t.Fatalf("output was delivered, so no in-place retry: %s", got)
	}
	// The worker's model_error rerun (or the task router's retry) sends the same
	// history again: the refused reply was never recorded.
	msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: hist, Tools: tools})
	if err != nil || msg.Text() != "on claude-opus-5" {
		t.Fatalf("reissue: %q %v", msg.Text(), err)
	}
	opens := opensOf(fakeBridgeCommands(t, logPath))
	if len(opens) != 2 || opens[1].Options.Model != "claude-opus-5" || !strings.Contains(opens[1].Prompt[0].Text, " assistant\nnoted\n") {
		t.Fatalf("reissue opens %+v", opens)
	}
	// (A key's first session logs no rebuild, so this is the only one.)
	if rb := bridgeLogs(logs, "[claude-bridge] rebuilding session"); len(rb) != 1 || !strings.Contains(attrOf(rb[0], "reason"), "refusal fallback") {
		t.Fatalf("the reissue's rebuild must name the refusal: %+v", rb)
	}
	// Stickiness survives a rebuild for another reason (a tool set change).
	extra := llm.ToolSchema{Name: "fetch_page", Description: "Fetch.", InputSchema: map[string]any{"type": "object"}}
	hist = append(hist, msg, llm.UserText("say:later"))
	if m, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: hist, Tools: []llm.ToolSchema{bridgeLookupTool, extra}}); err != nil || m.Text() != "later" {
		t.Fatalf("%q %v", m.Text(), err)
	}
	cmds := waitForCommands(t, logPath, func(c []fakeBridgeCmd) bool { return len(opensOf(c)) == 3 && hasCommand(c, "close", opens[1].Session) })
	if o := opensOf(cmds)[2].Options; o.Model != "claude-opus-5" || len(o.Tools) != 2 {
		t.Fatalf("rebuild after the switch: %+v", o)
	}
	var replaced *slog.Record
	for _, r := range bridgeLogs(logs, "[claude-bridge] session closed") {
		if attrOf(r, "session") == opens[1].Session {
			r := r
			replaced = &r
		}
	}
	if replaced == nil || attrOf(*replaced, "demoted") != "true" || attrOf(*replaced, "model") != "claude-opus-5" {
		t.Fatalf("close log of the fallback session %+v", replaced)
	}
	// Another key of the same provider is not affected.
	other := transcript.WithSessionID(context.Background(), "exp1-worker-other")
	if m, _, _, err := bridgeCall(other, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:nobody")}, Tools: tools}); err != nil || m.Text() != "on claude-opus-5-5" {
		t.Fatalf("other key: %q %v", m.Text(), err)
	}
}

// A refusal on the fallback model itself is the call's error: no switch, no
// second attempt, whether the profile names that model or the key was moved
// there by an earlier refusal.
func TestClaudeBridgeRefusalOnFallbackModelDoesNotLoop(t *testing.T) {
	logs := captureBridgeLogs(t)
	h, logPath := newFakeBridgeHost(t, time.Hour)
	p := newRefusalProvider(t, h, "claude-opus-5")
	ctx := transcript.WithSessionID(context.Background(), "exp1-worker-on-fallback")
	tools := []llm.ToolSchema{bridgeLookupTool}
	for i := 1; i <= 2; i++ {
		_, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:claude-opus-5")}, Tools: tools})
		if err == nil || !llmpool.Pinned(err) || !strings.Contains(err.Error(), "already on the refusal fallback model claude-opus-5") {
			t.Fatalf("call %d: %v", i, err)
		}
		if opens := len(opensOf(fakeBridgeCommands(t, logPath))); opens != i {
			t.Fatalf("call %d made %d opens in total", i, opens)
		}
	}
	// Refused on the profile's model, then again on the fallback model.
	p2 := newRefusalProvider(t, h, "claude-opus-5-5")
	before := len(opensOf(fakeBridgeCommands(t, logPath)))
	_, _, _, err := bridgeCall(transcript.WithSessionID(context.Background(), "exp1-worker-twice"), p2, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:*")}, Tools: tools})
	if err == nil || !strings.Contains(err.Error(), "already on the refusal fallback model") {
		t.Fatalf("err %v", err)
	}
	opens := opensOf(fakeBridgeCommands(t, logPath))[before:]
	if len(opens) != 2 || opens[0].Options.Model != "claude-opus-5-5" || opens[1].Options.Model != "claude-opus-5" {
		t.Fatalf("opens %+v", opens)
	}
	if n := len(bridgeLogs(logs, "[claude-bridge] refusal fallback")); n != 1 {
		t.Fatalf("%d switches logged", n)
	}
}

// A call without a session id switches only itself, and only in place.
func TestClaudeBridgeRefusalOneShotSwitchesOnlyThatCall(t *testing.T) {
	h, logPath := newFakeBridgeHost(t, time.Hour)
	p := newRefusalProvider(t, h, "claude-opus-5-5")
	if msg, _, _, err := bridgeCall(context.Background(), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:claude-opus-5-5")}}); err != nil || msg.Text() != "on claude-opus-5" {
		t.Fatalf("%q %v", msg.Text(), err)
	}
	if msg, _, _, err := bridgeCall(context.Background(), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:nobody")}}); err != nil || msg.Text() != "on claude-opus-5-5" {
		t.Fatalf("the next one-shot call is back on the profile's model: %q %v", msg.Text(), err)
	}
	_, _, _, err := bridgeCall(context.Background(), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refusemid:claude-opus-5-5")}})
	if err == nil || !strings.Contains(err.Error(), "without a session id") {
		t.Fatalf("err %v", err)
	}
	opens := opensOf(fakeBridgeCommands(t, logPath))
	var models []string
	for _, o := range opens {
		models = append(models, o.Options.Model)
	}
	if strings.Join(models, ",") != "claude-opus-5-5,claude-opus-5,claude-opus-5-5,claude-opus-5-5" {
		t.Fatalf("models %v", models)
	}
	p.mu.Lock()
	n := len(p.demoted)
	p.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d demotions remembered for calls without a session id", n)
	}
}

// The local-failure retry and the refusal switch have separate budgets: one
// does not use up or block the other, in either order.
func TestClaudeBridgeRefusalAndLocalRetryBudgets(t *testing.T) {
	for _, directive := range []string{"localthenrefuse:claude-opus-5-5", "refusethenlocal:claude-opus-5-5"} {
		t.Run(directiveName(directive), func(t *testing.T) {
			h, logPath := newFakeBridgeHost(t, time.Hour)
			p := newRefusalProvider(t, h, "claude-opus-5-5")
			ctx := transcript.WithSessionID(context.Background(), "exp1-worker-"+directiveName(directive))
			msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(directive)}, Tools: []llm.ToolSchema{bridgeLookupTool}})
			if err != nil || msg.Text() != "on claude-opus-5" {
				t.Fatalf("%q %v", msg.Text(), err)
			}
			if got := commandTypes(fakeBridgeCommands(t, logPath)); got != "open,open,open" {
				t.Fatalf("commands %s", got)
			}
		})
	}
}

// The switch lasts until the key's session is reaped as idle.
func TestClaudeBridgeRefusalFallbackEndsWhenReaped(t *testing.T) {
	h, logPath := newFakeBridgeHost(t, 150*time.Millisecond)
	p := newRefusalProvider(t, h, "claude-opus-5-5")
	key := "exp1-worker-reaped"
	ctx := transcript.WithSessionID(context.Background(), key)
	tools := []llm.ToolSchema{bridgeLookupTool}
	if msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:claude-opus-5-5")}, Tools: tools}); err != nil || msg.Text() != "on claude-opus-5" {
		t.Fatalf("%q %v", msg.Text(), err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		p.mu.Lock()
		_, live := p.sessions[key]
		_, demoted := p.demoted[key]
		p.mu.Unlock()
		if !live && !demoted {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("not reaped (live %v, demoted %v)", live, demoted)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("refuse:nobody")}, Tools: tools}); err != nil || msg.Text() != "on claude-opus-5-5" {
		t.Fatalf("after the reap: %q %v", msg.Text(), err)
	}
	if opens := opensOf(fakeBridgeCommands(t, logPath)); len(opens) != 3 {
		t.Fatalf("opens %d", len(opens))
	}
}

// Behind a failover pool with a paid member, a refusal never reaches the paid
// profile and never moves the subscription profile's breaker: switched in
// place, returned after output, refused again on the fallback model, or with
// the fallback off.
func TestClaudeBridgeRefusalDoesNotFailOver(t *testing.T) {
	for _, c := range []struct{ name, directive, answer string }{
		{"in-place", "refuse:haiku", "on claude-opus-5"},
		{"after-output", "refusemid:haiku", ""},
		{"refused-twice", "refuse:*", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			pool, reg, paid, _ := claudeFailoverPool(t)
			ctx := transcript.WithSessionID(context.Background(), "exp1-worker-pool-"+c.name)
			msg, _, _, err := bridgeCall(ctx, pool, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(c.directive)}, Tools: []llm.ToolSchema{bridgeLookupTool}})
			if c.answer != "" {
				if err != nil || msg.Text() != c.answer {
					t.Fatalf("%q %v", msg.Text(), err)
				}
			} else if err == nil || errors.Is(err, llmpool.ErrExhausted) || !strings.Contains(err.Error(), "refusal") {
				t.Fatalf("err %v", err)
			}
			if n := paid.calls.Load(); n != 0 {
				t.Fatalf("the paid profile was called %d times", n)
			}
			if st := reg.Get(1); st.Fails != 0 || st.Trips != 0 || st.Open() {
				t.Fatalf("the subscription profile's breaker moved: %+v", st)
			}
		})
	}
}
