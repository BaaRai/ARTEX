package intercept

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

// Onda 8 T2 — the env contract that carries the session identity from the
// task-scoped call sites down to artex-exec-wrap. Same gate semantics as
// ApplyTargetIdentity (task lane only, conversation excluded), minus the
// per-URL origin gate: the env is built BEFORE the bins' argv exist, so the
// origin decision lives on the wrap side (it ships the allowlist too).

const envIdentityBody = `{"9":{"reference":"X9","origins":["https://b.test","https://a.test"],
	"headers":{"X-Engagement-Ref":"x9","User-Agent":"map-noop"}}}`

func TestIdentityEnvForFullTaskLane(t *testing.T) {
	id := identityFor(t, "9", envIdentityBody)
	ctx := WithTargetScope(context.Background(), TargetScope{TaskID: "9", AssessmentIdentity: id})
	env := IdentityEnvFor(ctx)
	if env == nil {
		t.Fatal("nil env for a scoped task identity")
	}
	if got := env["ARTEX_IDENTITY_USER_AGENT"]; got != "ARTEX-Assessment/1.0 (engagement=X9)" {
		t.Fatalf("user agent var = %q", got)
	}
	raw, err := base64.RawURLEncoding.DecodeString(env["ARTEX_IDENTITY_HEADERS"])
	if err != nil {
		t.Fatalf("headers var is not raw-url base64: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("headers payload not JSON: %v", err)
	}
	if len(m) != 1 || m["X-Engagement-Ref"] != "x9" {
		t.Fatalf("headers payload = %v — User-Agent must be stripped (wave-4 no-op parity)", m)
	}
	if got := env["ARTEX_IDENTITY_ORIGINS"]; got != "https://a.test:443,https://b.test:443" {
		t.Fatalf("origins var = %q, want the sorted deterministic join (normalized keys, wave-4 shape)", got)
	}
	if n := len(env); n != 3 {
		t.Errorf("env carries %d vars, want exactly 3: %v", n, env)
	}
}

func TestIdentityEnvForHeaderlessIdentity(t *testing.T) {
	id := identityFor(t, "9", `{"9":{"reference":"X9","origins":["https://a.test"]}}`)
	ctx := WithTargetScope(context.Background(), TargetScope{TaskID: "9", AssessmentIdentity: id})
	env := IdentityEnvFor(ctx)
	if env == nil {
		t.Fatal("nil env")
	}
	if _, ok := env["ARTEX_IDENTITY_HEADERS"]; ok {
		t.Error("headers var present for a headerless identity")
	}
	if got := env["ARTEX_IDENTITY_USER_AGENT"]; got == "" {
		t.Error("UA var missing")
	}
	if got := env["ARTEX_IDENTITY_ORIGINS"]; got != "https://a.test:443" {
		t.Errorf("origins var = %q", got)
	}
}

func TestIdentityEnvForGatesNil(t *testing.T) {
	id := identityFor(t, "9", envIdentityBody)
	cases := []struct {
		name string
		ctx  context.Context
	}{
		{"no scope", context.Background()},
		{"zero identity", WithTargetScope(context.Background(), TargetScope{TaskID: "9"})},
		{"empty task id", WithTargetScope(context.Background(), TargetScope{AssessmentIdentity: id})},
		{"conversation lane", WithTargetScope(context.Background(), TargetScope{TaskID: "9", ConversationID: 7, AssessmentIdentity: id})},
	}
	for _, tc := range cases {
		if got := IdentityEnvFor(tc.ctx); got != nil {
			t.Errorf("%s: env = %v, want nil", tc.name, got)
		}
	}
	if !strings.Contains(strings.Join([]string{"x"}, ","), "x") {
		t.Fatal("sanity")
	}
}
