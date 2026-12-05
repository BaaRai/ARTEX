package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// Onda 8 T2 — the Bash tool env layers the task identity over the proxy env:
// bins launched through it learn the engagement face via the ARTEX_IDENTITY_*
// contract consumed by artex-exec-wrap. The conversation lane stays untouched.

const bashEnvIdentityBody = `{"9":{"reference":"X9","origins":["https://target.example"],
	"headers":{"X-Engagement-Ref":"x9"}}}`

func envMap(kv []string) map[string]string {
	m := map[string]string{}
	for _, e := range kv {
		k, v, _ := strings.Cut(e, "=")
		m[k] = v
	}
	return m
}

func hasIdentityPrefix(m map[string]string) bool {
	for k := range m {
		if strings.HasPrefix(k, "ARTEX_IDENTITY_") {
			return true
		}
	}
	return false
}

func TestBashToolEnvCarriesIdentityWhenScoped(t *testing.T) {
	id := identityFrom(t, bashEnvIdentityBody)
	ctx := intercept.WithTargetScope(context.Background(),
		intercept.TargetScope{TaskID: "9", AssessmentIdentity: id})
	m := envMap(bashToolEnv(ctx, "http://127.0.0.1:8788", "/ca.pem"))
	if !strings.Contains(m["HTTP_PROXY"], "127.0.0.1:8788") &&
		!strings.Contains(m["http_proxy"], "127.0.0.1:8788") {
		t.Fatalf("proxy env lost in the merge: %v", m)
	}
	if got := m["ARTEX_IDENTITY_USER_AGENT"]; got != "ARTEX-Assessment/1.0 (engagement=X9)" {
		t.Errorf("identity UA var = %q", got)
	}
	if got := m["ARTEX_IDENTITY_ORIGINS"]; got != "https://target.example:443" {
		t.Errorf("identity origins var = %q", got)
	}
	if _, ok := m["ARTEX_IDENTITY_HEADERS"]; !ok {
		t.Error("identity headers var missing")
	}
}

func TestBashToolEnvUnscopedKeepsProxyOnly(t *testing.T) {
	m := envMap(bashToolEnv(context.Background(), "http://127.0.0.1:8788", "/ca.pem"))
	if hasIdentityPrefix(m) {
		t.Errorf("unscoped lane grew identity vars: %v", m)
	}
	if !strings.Contains(m["HTTP_PROXY"], "127.0.0.1:8788") &&
		!strings.Contains(m["http_proxy"], "127.0.0.1:8788") {
		t.Fatalf("proxy env broken: %v", m)
	}
}

func TestBashToolEnvConversationLaneIsProxyOnly(t *testing.T) {
	id := identityFrom(t, bashEnvIdentityBody)
	ctx := intercept.WithTargetScope(context.Background(),
		intercept.TargetScope{TaskID: "9", ConversationID: 7, AssessmentIdentity: id})
	m := envMap(bashToolEnv(ctx, "http://127.0.0.1:8788", "/ca.pem"))
	if hasIdentityPrefix(m) {
		t.Errorf("conversation lane grew identity vars: %v", m)
	}
}
