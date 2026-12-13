package intercept

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/config"
)

func identityScopeCtx(t *testing.T, taskID string, conversationID int64, raw string) context.Context {
	t.Helper()
	var tas config.TaskUserAgents
	if err := json.Unmarshal([]byte(raw), &tas); err != nil {
		t.Fatal(err)
	}
	id := tas["1"]
	return WithTargetScope(context.Background(), TargetScope{
		TaskID:             taskID,
		ConversationID:     conversationID,
		AssessmentIdentity: id,
	})
}

func TestIdentityEnvForScopedTask(t *testing.T) {
	ctx := identityScopeCtx(t, "t-1", 0, `{"1":{"reference":"FS-17","origins":["https://b.com","https://a.com"]}}`)
	env := IdentityEnvFor(ctx)
	if env == nil {
		t.Fatal("nil env for a scoped task lane")
	}
	if env[EnvIdentityUserAgent] != "ARTEX-Assessment/1.0 (engagement=FS-17)" {
		t.Fatalf("UA = %q", env[EnvIdentityUserAgent])
	}
	if env[EnvIdentityOrigins] != "https://a.com:443,https://b.com:443" {
		t.Fatalf("origins = %q, want sorted", env[EnvIdentityOrigins])
	}
}

func TestIdentityEnvForExcludedLanes(t *testing.T) {
	cases := []struct {
		name string
		ctx  context.Context
	}{
		{"no scope", context.Background()},
		{"conversation lane", identityScopeCtx(t, "t-1", 7, `{"1":{"reference":"FS-17","origins":["https://a.com"]}}`)},
		{"no task", identityScopeCtx(t, "", 0, `{"1":{"reference":"FS-17","origins":["https://a.com"]}}`)},
		{"empty identity", WithTargetScope(context.Background(), TargetScope{TaskID: "t-1"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if env := IdentityEnvFor(tc.ctx); env != nil {
				t.Fatalf("env = %v, want nil", env)
			}
		})
	}
}
