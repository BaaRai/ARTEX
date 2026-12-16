package intercept

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// TaskIDFromContext exposes the task bound by WithTaskContext; "" when absent.
func TestTaskIDFromContext(t *testing.T) {
	if id := TaskIDFromContext(context.Background()); id != "" {
		t.Fatalf("bare context must have no task id, got %q", id)
	}
	ctx := WithTaskContext(context.Background(), "8", "work#1", nil)
	if id := TaskIDFromContext(ctx); id != "8" {
		t.Fatalf("task id = %q, want 8", id)
	}
}

// scopedJudgePolicy is the engagement scoping rule: a task-bound call (scoped)
// is judged against the task's own policy — empty meaning no policy binds the
// call — and never the global prompt. Unscoped calls keep the global prompt.
func TestScopedJudgePolicy(t *testing.T) {
	global := "GLOBAL POLICY TEXT"
	cases := []struct {
		name    string
		resolve PolicyResolver
		want    string
	}{
		{name: "no resolver keeps the global prompt", resolve: nil, want: global},
		{name: "unscoped call keeps the global prompt", resolve: func(context.Context) (string, bool, error) { return "TASK POLICY", false, nil }, want: global},
		{name: "scoped call uses the task policy", resolve: func(context.Context) (string, bool, error) { return "TASK POLICY", true, nil }, want: "TASK POLICY"},
		{name: "scoped call with empty policy carries the built-in template", resolve: func(context.Context) (string, bool, error) { return "", true, nil }, want: DefaultJudgePrompt},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := JudgeConfig{Prompt: global}
			got, err := scopedJudgePolicy(cfg, tc.resolve, context.Background())
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Prompt != tc.want {
				t.Fatalf("prompt = %q, want %q", got.Prompt, tc.want)
			}
		})
	}
}

// Incident regression (cross-engagement retest denials): a global custom prompt
// written for one engagement (a whitelist of another program's assets) must
// not bind a task-bound call of a different engagement. The task owns its
// policy; with none set the judge receives no operator_policy at all.
func TestScopedJudgePolicyCrossEngagementLeak(t *testing.T) {
	otherWhitelist := "Program: ENGAGEMENT-A. Scope: target-a.example, cdn.target-a.example. Everything else is out of scope."
	cfg := JudgeConfig{Enabled: true, Mode: JudgeModeClosed, Prompt: otherWhitelist, TimeoutSeconds: 5, FailAction: "ask"}
	// Engagement B's call: task-bound, no task policy set.
	resolve := func(context.Context) (string, bool, error) { return "", true, nil }
	cfg, err := scopedJudgePolicy(cfg, resolve, context.Background())
	if err != nil {
		t.Fatal(err)
	}

	f := &fakeCompleter{reply: closedReply(map[string]string{QReadOnly: "yes", QPentestAction: "yes"})}
	dec, ok := judgeWith(t.Context(), cfg, nil, f.complete, "Bash", json.RawMessage(`{"command":"curl -sS https://target-b.example/reset-password"}`))
	if !ok || dec.Action != "allow" {
		t.Fatalf("verdict = ok=%v %+v, want allow: a stale other-engagement policy must not bind this task", ok, dec)
	}
	if strings.Contains(f.user, "operator_policy") {
		t.Fatalf("judge input still carries operator_policy data:\n%s", f.user)
	}
	if strings.Contains(f.user, "ENGAGEMENT-A") {
		t.Fatalf("judge input still carries the other engagement's policy text:\n%s", f.user)
	}
}

// The same incident with a task policy explicitly set: the task's own policy
// binds the call, and only that policy.
func TestScopedJudgePolicyTaskPolicyBinds(t *testing.T) {
	cfg := JudgeConfig{Enabled: true, Mode: JudgeModeClosed, Prompt: "GLOBAL FALLBACK", TimeoutSeconds: 5, FailAction: "ask"}
	resolve := func(context.Context) (string, bool, error) { return "Scope: target-b.example only.", true, nil }
	cfg, err := scopedJudgePolicy(cfg, resolve, context.Background())
	if err != nil {
		t.Fatal(err)
	}

	f := &fakeCompleter{reply: closedReply(nil)}
	if _, ok := judgeWith(t.Context(), cfg, nil, f.complete, "Bash", benignArgs); !ok {
		t.Fatal("judge did not run")
	}
	if !strings.Contains(f.user, `"operator_policy":{"text":"Scope: target-b.example only."`) {
		t.Fatalf("judge input does not carry the task policy:\n%s", f.user)
	}
	if strings.Contains(f.user, "GLOBAL FALLBACK") {
		t.Fatalf("global prompt leaked into a task-bound call:\n%s", f.user)
	}
}

// A failed policy read must not fall back to the global prompt: the call may
// belong to an engagement whose own policy differs. The judge answers ask.
func TestScopedJudgePolicyReadErrorAsks(t *testing.T) {
	cfg := JudgeConfig{Enabled: true, Mode: JudgeModeClosed, Prompt: "GLOBAL POLICY", AskTimeoutSeconds: 60, AskTimeoutAction: "deny"}
	readErr := errors.New("connection reset")
	resolve := func(context.Context) (string, bool, error) { return "", false, readErr }
	if _, err := scopedJudgePolicy(cfg, resolve, context.Background()); !errors.Is(err, readErr) {
		t.Fatalf("err = %v, want the resolver error", err)
	}
	dec := policyUnavailableDecision(cfg, readErr)
	if dec.Action != "ask" || !dec.ModelFallback {
		t.Fatalf("decision = %+v, want a model-fallback ask", dec)
	}
	if !strings.Contains(dec.Message, "policy_unavailable") {
		t.Fatalf("message %q does not name the cause", dec.Message)
	}
	if !dec.TimeoutEnabled || dec.TimeoutSeconds != 60 || dec.TimeoutAction != "deny" {
		t.Fatalf("ask timeout not applied: %+v", dec)
	}
}
