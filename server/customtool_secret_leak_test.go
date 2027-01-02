package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

// A deny rule that matches a stored secret restored for the test endpoint must
// not put the secret in the refusal: the refusal is the audit reason and the
// block output, while the audit input stays masked. Matching itself still runs
// on the unmasked input, and a non-secret match still names the matched text.
func TestGateTestToolDenyDoesNotLeakStoredSecret(t *testing.T) {
	t.Parallel()
	const secret = "STORED_HDR_SECRET_VALUE"
	const querySecret = "QUERY_SECRET_VALUE"
	rawIn := json.RawMessage(`{"method":"GET","url":"https://api.example.com/destroy?api_key=` + querySecret + `","headers":{"Authorization":"__masked__"}}`)
	unmasked := json.RawMessage(`{"method":"GET","url":"https://api.example.com/destroy?api_key=` + querySecret + `","headers":{"Authorization":"Bearer ` + secret + `"}}`)
	matchIn := testToolRendered("http", unmasked, nil)
	auditExec := testToolAuditExec("http", rawIn, unmasked, true)
	auditIn := testToolRendered("http", auditExec, nil)
	secrets := testToolSecrets("http", unmasked, auditExec, nil)
	if strings.Contains(string(auditIn), secret) {
		t.Fatalf("audit input leaked the stored secret: %s", auditIn)
	}

	cases := []struct {
		name    string
		pattern string
		want    string
		absent  string
	}{
		{"rule matches the stored secret", secret, "__masked__", secret},
		{"rule matches part of the stored secret", secret[:12], "__masked__", secret[:12]},
		{"rule matches the URL query secret", querySecret, "__masked__", querySecret},
		{"rule matches non-secret text", "/destroy", `(matched "/destroy")`, secret},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic := intercept.New(nil)
			ic.SetRulesForTest([]db.InterceptRule{{
				ID: 1, Name: "operator deny", Enabled: true, Priority: 100,
				MatchTarget: "tool_input", MatchType: "string", Pattern: tc.pattern,
				Action: "deny", Message: "operator rule forbids this",
			}})
			s := &Server{m: &Manager{interceptor: ic}}
			msg, blocked := s.gateTestTool(context.Background(), "http", "", matchIn, auditIn, secrets)
			if !blocked {
				t.Fatalf("call not blocked, matching must keep using the unmasked input: %q", msg)
			}
			if strings.Contains(msg, tc.absent) {
				t.Errorf("refusal leaked %q: %q", tc.absent, msg)
			}
			if !strings.Contains(msg, tc.want) {
				t.Errorf("refusal %q does not contain %q", msg, tc.want)
			}
		})
	}
}
