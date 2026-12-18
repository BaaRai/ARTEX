package agent

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func f64(v float64) *float64 { return &v }

func TestClaudeQuotaObserve(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	resets := now.Add(3 * time.Hour)
	cases := []struct {
		name   string
		info   bridgeRateLimit
		reason string // "" = no hold
	}{
		{"allowed", bridgeRateLimit{Status: "allowed", ResetsAt: resets.Unix(), RateLimitType: "five_hour"}, ""},
		{"allowed with a high figure", bridgeRateLimit{Status: "allowed", ResetsAt: resets.Unix(), RateLimitType: "five_hour", Utilization: f64(0.95)}, ClaudeQuotaNearLimit},
		{"warning below the stop", bridgeRateLimit{Status: "allowed_warning", ResetsAt: resets.Unix(), RateLimitType: "five_hour", Utilization: f64(0.75)}, ""},
		{"warning without a figure", bridgeRateLimit{Status: "allowed_warning", ResetsAt: resets.Unix(), RateLimitType: "seven_day"}, ""},
		{"utilization past the stop", bridgeRateLimit{Status: "allowed_warning", ResetsAt: resets.Unix(), RateLimitType: "five_hour", Utilization: f64(0.92)}, ClaudeQuotaNearLimit},
		{"threshold past the stop", bridgeRateLimit{Status: "allowed_warning", ResetsAt: resets.Unix(), RateLimitType: "seven_day", SurpassedThreshold: f64(0.9)}, ClaudeQuotaNearLimit},
		{"rejected", bridgeRateLimit{Status: "rejected", ResetsAt: resets.Unix(), RateLimitType: "five_hour"}, ClaudeQuotaExhausted},
		{"served from extra usage", bridgeRateLimit{Status: "rejected", ResetsAt: resets.Unix(), RateLimitType: "five_hour", IsUsingOverage: true, OverageStatus: "allowed"}, ClaudeQuotaExtraUsage},
		{"extra usage in use", bridgeRateLimit{Status: "allowed", ResetsAt: resets.Unix(), OverageInUse: true}, ClaudeQuotaExtraUsage},
		{"limited by the extra-usage budget", bridgeRateLimit{Status: "allowed_warning", ResetsAt: resets.Unix(), RateLimitType: "overage"}, ClaudeQuotaExtraUsage},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			q := newBridgeQuota(0.9)
			q.observe(c.info, now)
			h := q.check(now)
			if c.reason == "" {
				if h != nil {
					t.Fatalf("unexpected hold %+v", h)
				}
				return
			}
			if h == nil || h.Reason != c.reason {
				t.Fatalf("hold %+v, want reason %s", h, c.reason)
			}
			if !h.ResetsAt.Equal(resets) || !h.Until.Equal(resets.Add(claudeQuotaResetGrace)) {
				t.Fatalf("resets %v until %v", h.ResetsAt, h.Until)
			}
			if !IsQuotaExhaustedMessage(h.Error()) || !llmpool.Pinned(h) || strings.Contains(strings.ToLower(h.Error()), "rate limit") {
				t.Fatalf("error text %q", h.Error())
			}
		})
	}
}

func TestClaudeQuotaHoldLifecycle(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	q := newBridgeQuota(0.9)
	// No reset time: hold for the fallback wait, then probe.
	q.observe(bridgeRateLimit{Status: "rejected"}, now)
	h := q.check(now)
	if h == nil || !h.ResetsAt.IsZero() || !h.Until.Equal(now.Add(claudeQuotaFallbackWait)) || !strings.Contains(h.Error(), "reset time unknown") {
		t.Fatalf("hold %+v / %v", h, h)
	}
	// A later hold (a weekly window) replaces it; an earlier one does not.
	weekly := now.Add(72 * time.Hour)
	q.observe(bridgeRateLimit{Status: "rejected", ResetsAt: weekly.Unix(), RateLimitType: "seven_day"}, now)
	q.observe(bridgeRateLimit{Status: "rejected", ResetsAt: now.Add(time.Hour).Unix(), RateLimitType: "five_hour"}, now)
	if h := q.check(now); h == nil || h.LimitType != "seven_day" {
		t.Fatalf("hold %+v", h)
	}
	// A report that looks fine never lifts a hold.
	q.observe(bridgeRateLimit{Status: "allowed", RateLimitType: "five_hour"}, now)
	if q.check(now) == nil {
		t.Fatal("an allowed report lifted the hold")
	}
	// It expires on its own.
	if h := q.check(weekly.Add(claudeQuotaResetGrace)); h != nil {
		t.Fatalf("expired hold still active: %+v", h)
	}
	q.observe(bridgeRateLimit{Status: "rejected", ResetsAt: weekly.Unix()}, now)
	q.release()
	if q.check(now) != nil {
		t.Fatal("release did not lift the hold")
	}
}

// The server seeds a login's hold from persisted waits at startup and lifts it
// when the operator resumes by hand.
func TestClaudeSubscriptionHoldSeedAndRelease(t *testing.T) {
	token := ClaudeCredentialKey("sk-ant-oat01-SEED-TESTONLY")
	q := sharedBridgeHost().quotas.of(token)
	other := ClaudeCredentialKey("sk-ant-oat01-SEED-OTHER-TESTONLY")
	login := sharedBridgeHost().quotas.of(other)
	t.Cleanup(q.release)
	t.Cleanup(login.release)
	until := time.Now().Add(time.Hour)
	HoldClaudeSubscription(token, until, "seven_day")
	h := q.check(time.Now())
	if h == nil || h.Reason != ClaudeQuotaManual || !h.Until.Equal(until) || h.LimitType != "seven_day" || !IsQuotaExhaustedMessage(h.Error()) || h.Credential != token {
		t.Fatalf("seeded hold %+v", h)
	}
	if ClaudeSubscriptionHold(other) != nil || ClaudeSubscriptionHold(ClaudeCredentialKey("sk-ant-oat01-OTHER-TESTONLY")) != nil {
		t.Fatal("seeding one login held another")
	}
	if ClaudeSubscriptionHold(token) == nil {
		t.Fatal("ClaudeSubscriptionHold does not report the seeded hold")
	}
	HoldClaudeSubscription(other, until, "")
	ReleaseClaudeSubscription(token)
	if q.check(time.Now()) != nil {
		t.Fatal("release left the hold")
	}
	if login.check(time.Now()) == nil {
		t.Fatal("releasing one login released another")
	}
	HoldClaudeSubscription(token, time.Now().Add(-time.Minute), "")
	if q.check(time.Now()) != nil {
		t.Fatal("a wait that already ended must not hold")
	}
}

// A credential key names a login without revealing its token.
func TestClaudeCredentialKey(t *testing.T) {
	const tok = "sk-ant-oat01-KEY-TESTONLY"
	k := ClaudeCredentialKey(tok)
	if ClaudeCredentialKey("") != "" || ClaudeCredentialKey("  ") != "" {
		t.Fatal("no token has no credential key")
	}
	if k != ClaudeCredentialKey(" "+tok+" ") || k == ClaudeCredentialKey(tok+"x") || !strings.HasPrefix(k, "token:") || len(k) != len("token:")+16 {
		t.Fatalf("key %q", k)
	}
	if strings.Contains(k, "TESTONLY") || strings.Contains(k, "sk-ant") {
		t.Fatalf("the key reveals the token: %q", k)
	}
}

// A hold stops the sessions of its own token only.
func TestClaudeBridgeHoldsArePerLogin(t *testing.T) {
	h, _ := newFakeBridgeHost(t, time.Hour)
	mk := func(token string) *claudeBridgeProvider {
		p, err := newClaudeBridgeProvider(ConfigFrom("claude-oauth", "haiku", "", token, ""), h)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	a, b, c3 := mk("sk-ant-oat01-ACCOUNT-A-TESTONLY"), mk("sk-ant-oat01-ACCOUNT-B-TESTONLY"), mk("sk-ant-oat01-ACCOUNT-C-TESTONLY")
	tools := []llm.ToolSchema{bridgeLookupTool}
	call := func(p *claudeBridgeProvider, key, directive string) error {
		_, _, _, err := bridgeCall(transcript.WithSessionID(context.Background(), key), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText(directive)}, Tools: tools})
		return err
	}
	err := call(a, "exp1-worker-pa", "quota")
	qe, ok := ClaudeQuotaFrom(err)
	if !ok || qe.Credential != a.credential {
		t.Fatalf("quota on A: %v", err)
	}
	if strings.Contains(err.Error(), "token:") {
		t.Fatalf("the credential key leaked into the error text: %v", err)
	}
	if _, held := ClaudeQuotaFrom(call(a, "exp1-worker-pa2", "say:again")); !held {
		t.Fatal("A's other sessions must stop too")
	}
	if err := call(b, "exp1-worker-pb", "say:b runs"); err != nil {
		t.Fatalf("B is another account: %v", err)
	}
	if err := call(c3, "exp1-worker-ps", "say:c runs"); err != nil {
		t.Fatalf("C is another account: %v", err)
	}
	if err := call(b, "exp1-worker-pb2", "warn:0.95"); err != nil {
		t.Fatalf("the running turn finishes: %v", err)
	}
	if _, held := ClaudeQuotaFrom(call(b, "exp1-worker-pb3", "say:next")); !held {
		t.Fatal("B's rate-limit report did not hold B")
	}
	if err := call(c3, "exp1-worker-ps2", "say:still runs"); err != nil {
		t.Fatalf("B's report held C: %v", err)
	}
	if h.quotas.of(a.credential).check(time.Now()) == nil || h.quotas.of(b.credential).check(time.Now()) == nil || h.quotas.of(c3.credential).check(time.Now()) != nil {
		t.Fatal("holds are not per login")
	}
}

// A hard rejection holds the subscription: the call that hit it fails with a
// pinned quota error, and the next call fails at once without reaching the
// sidecar.
func TestClaudeBridgeQuotaRejectionHoldsLaterCalls(t *testing.T) {
	h, logPath := newFakeBridgeHost(t, time.Hour)
	p := newFakeBridgeProvider(t, h)
	tools := []llm.ToolSchema{bridgeLookupTool}
	_, _, _, err := bridgeCall(transcript.WithSessionID(context.Background(), "exp1-worker-q1"), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("quota")}, Tools: tools})
	qe, ok := ClaudeQuotaFrom(err)
	if !ok || qe.Reason != ClaudeQuotaExhausted || qe.LimitType != "five_hour" || !llmpool.Pinned(err) {
		t.Fatalf("err %v", err)
	}
	if want := time.Unix(fakeBridgeResetsAt(), 0); !qe.ResetsAt.Equal(want) || !qe.Until.Equal(want.Add(claudeQuotaResetGrace)) {
		t.Fatalf("resets %v until %v, want %v", qe.ResetsAt, qe.Until, want)
	}
	before := len(fakeBridgeCommands(t, logPath))
	// Another worker's call, and a one-shot helper call: both refused locally.
	_, _, _, err2 := bridgeCall(transcript.WithSessionID(context.Background(), "exp1-worker-q2"), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("say:hi")}, Tools: tools})
	_, _, _, err3 := p.Complete(context.Background(), llm.CompletionRequest{Messages: []llm.Message{llm.UserText("say:summary")}})
	for _, e := range []error{err2, err3} {
		if q, ok := ClaudeQuotaFrom(e); !ok || q.Reason != ClaudeQuotaExhausted {
			t.Fatalf("held call: %v", e)
		}
	}
	if after := len(fakeBridgeCommands(t, logPath)); after != before {
		t.Fatalf("a held call reached the sidecar (%d -> %d commands)", before, after)
	}
}

// Crossing the stop threshold, or being served from extra usage, lets the
// running turn finish and stops the next one.
func TestClaudeBridgeNearLimitAndExtraUsageStopNewTurns(t *testing.T) {
	for _, c := range []struct{ directive, reason string }{{"warn:0.93", ClaudeQuotaNearLimit}, {"overage", ClaudeQuotaExtraUsage}} {
		t.Run(c.reason, func(t *testing.T) {
			h, logPath := newFakeBridgeHost(t, time.Hour)
			p := newFakeBridgeProvider(t, h)
			ctx := transcript.WithSessionID(context.Background(), "exp1-worker-n1")
			tools := []llm.ToolSchema{bridgeLookupTool}
			hist := []llm.Message{llm.UserText(c.directive)}
			msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: hist, Tools: tools})
			if err != nil || msg.Text() != "answered" {
				t.Fatalf("the running turn must finish: %q %v", msg.Text(), err)
			}
			hist = append(hist, msg, llm.UserText("say:next"))
			_, _, _, err = bridgeCall(ctx, p, llm.CompletionRequest{Messages: hist, Tools: tools})
			qe, ok := ClaudeQuotaFrom(err)
			if !ok || qe.Reason != c.reason {
				t.Fatalf("next turn: %v", err)
			}
			if c.reason == ClaudeQuotaNearLimit && (qe.Used != 0.93 || qe.Stop != claudeQuotaStop || !strings.Contains(err.Error(), "93% of the seven_day window")) {
				t.Fatalf("near-limit detail: %v", err)
			}
			if got := commandTypes(fakeBridgeCommands(t, logPath)); got != "open" {
				t.Fatalf("commands %s", got)
			}
			// A warning below the stop threshold changes nothing.
			h2, _ := newFakeBridgeHost(t, time.Hour)
			p2 := newFakeBridgeProvider(t, h2)
			hist2 := []llm.Message{llm.UserText("warn:0.5")}
			m2, _, _, err := bridgeCall(ctx, p2, llm.CompletionRequest{Messages: hist2, Tools: tools})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, _, err := bridgeCall(ctx, p2, llm.CompletionRequest{Messages: append(hist2, m2, llm.UserText("say:fine")), Tools: tools}); err != nil {
				t.Fatalf("below the threshold: %v", err)
			}
		})
	}
}

func TestClaudeOAuthDefaultsToOpusHighEffort(t *testing.T) {
	h, logPath := newFakeBridgeHost(t, time.Hour)
	c := ConfigFrom("claude-oauth", "", "", fakeProfileToken, "")
	if c.Model != "opus" {
		t.Fatalf("default model %q", c.Model)
	}
	p, err := newClaudeBridgeProvider(c, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := bridgeCall(context.Background(), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("say:hi")}}); err != nil {
		t.Fatal(err)
	}
	o := fakeBridgeCommands(t, logPath)[0].Options
	if o.Model != "opus" || o.Effort != "high" {
		t.Fatalf("open options model %q effort %q", o.Model, o.Effort)
	}
	// An explicit choice wins.
	explicit := ConfigFrom("claude-oauth", "sonnet", "", "", "")
	explicit.ReasoningEffort = "low"
	pe, err := newClaudeBridgeProvider(explicit, h)
	if err != nil || pe.model != "sonnet" || pe.effort != "low" {
		t.Fatalf("explicit profile: %+v %v", pe, err)
	}
	// An empty model on a hand-built config still gets the default.
	if pz, _ := newClaudeBridgeProvider(Config{Format: FormatClaudeOAuth}, h); pz.model != defaultClaudeOAuthModel || pz.effort != defaultClaudeOAuthEffort {
		t.Fatalf("zero config: %q %q", pz.model, pz.effort)
	}
	// claude-oauth has no env-only setup: the token lives in a saved profile.
	t.Setenv("ARTEX_LLM_PROVIDER", "claude-oauth")
	t.Setenv("ARTEX_LLM_MODEL", "")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-api03-not-used")
	if env, ok := FromEnv(); ok {
		t.Fatalf("env-only setup %+v", env)
	}
}

// Every rebuild says why at info level, and a session's counters are logged
// when it closes.
func TestClaudeBridgeRebuildAndCloseLogs(t *testing.T) {
	handler := &recordCaptureHandler{}
	prev := slog.Default()
	slog.SetDefault(slog.New(handler))
	t.Cleanup(func() { slog.SetDefault(prev) })

	h, _ := newFakeBridgeHost(t, time.Hour)
	p := newFakeBridgeProvider(t, h)
	ctx := transcript.WithSessionID(context.Background(), "exp1-worker-log")
	hist := []llm.Message{llm.UserText(`call:lookup:{"city":"Oslo"}`)}
	msg, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: hist, Tools: []llm.ToolSchema{bridgeLookupTool}})
	if err != nil {
		t.Fatal(err)
	}
	extra := llm.ToolSchema{Name: "fetch_page", Description: "Fetch.", InputSchema: map[string]any{"type": "object"}}
	hist = append(hist, msg, toolResultMsg(llm.ToolResultText(msg.ToolUses()[0].ID, "OSL-1", false)))
	if _, _, _, err := bridgeCall(ctx, p, llm.CompletionRequest{Messages: hist, Tools: []llm.ToolSchema{bridgeLookupTool, extra}}); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	s := p.sessions["exp1-worker-log"]
	p.mu.Unlock()
	if s == nil || s.rebuilds != 1 || s.openedFor != "tool set changed" {
		t.Fatalf("session %+v", s)
	}
	var rebuild, closed *slog.Record
	for _, r := range handler.snapshot() {
		r := r
		switch r.Message {
		case "[claude-bridge] rebuilding session":
			rebuild = &r
		case "[claude-bridge] session closed":
			closed = &r
		}
	}
	if rebuild == nil || rebuild.Level != slog.LevelInfo || attrOf(*rebuild, "reason") != "tool set changed" || attrOf(*rebuild, "rebuild") != "1" {
		t.Fatalf("rebuild log %+v", rebuild)
	}
	// The replaced session's counters: one turn, one tool call, the fake's usage.
	if closed == nil || closed.Level != slog.LevelInfo || attrOf(*closed, "turns") != "1" || attrOf(*closed, "tool_calls") != "1" ||
		attrOf(*closed, "cache_read_tokens") != "3" || attrOf(*closed, "cache_write_tokens") != "2" || !strings.HasPrefix(attrOf(*closed, "reason"), "replaced: tool set changed") {
		t.Fatalf("close log %+v", closed)
	}
	// A one-shot call logs at debug, its only turn counted before the close.
	if _, _, _, err := bridgeCall(context.Background(), p, llm.CompletionRequest{Messages: []llm.Message{llm.UserText("say:once")}}); err != nil {
		t.Fatal(err)
	}
	var oneShot *slog.Record
	for _, r := range handler.snapshot() {
		r := r
		if r.Message == "[claude-bridge] session closed" && attrOf(r, "key") == "" {
			oneShot = &r
		}
	}
	if oneShot == nil || oneShot.Level != slog.LevelDebug || attrOf(*oneShot, "turns") != "1" || attrOf(*oneShot, "cache_read_tokens") != "3" {
		t.Fatalf("one-shot close log %+v", oneShot)
	}
}

func attrOf(r slog.Record, key string) string {
	out := ""
	r.Attrs(func(a slog.Attr) bool {
		if a.Key == key {
			out = a.Value.String()
			return false
		}
		return true
	})
	return out
}
