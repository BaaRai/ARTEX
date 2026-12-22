package sandbox

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEgressReasonCode(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"allow", nil, ""},
		{"dns", fmt.Errorf("TARGET_RESOLVE_FAILED: %w", ErrEgressDNS), EgressReasonDNS},
		{"upstream", fmt.Errorf("egress: %w", ErrEgressUpstream), EgressReasonUpstream},
		{"management", errManagementNetwork, EgressReasonManagement},
		{"not in scope", fmt.Errorf(`egress denied: domain "x" is %w`, errEgressNotInScope), EgressReasonNotInScope},
		{"never allowed", fmt.Errorf(`egress denied: "x" resolved only to %w address 10.0.0.1`, errEgressNeverAllowed), EgressReasonNeverAllowed},
		{"private not never", fmt.Errorf(`egress denied: "x" resolved only to disallowed/private/non-public address 10.0.0.1 (%w)`, errEgressNotInScope), EgressReasonNotInScope},
		{"block rule", fmt.Errorf(`egress denied: domain "x" is %w`, errEgressDenyRule), EgressReasonDenyRule},
		{"spoofed host text", errors.New(`egress denied: domain "blocked by evil.example"`), EgressReasonDenied},
		{"invalid port", errors.New("egress denied: invalid port 0"), EgressReasonInvalidPort},
		{"other", errors.New("boom"), EgressReasonDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := EgressReasonCode(tc.err); got != tc.want {
				t.Fatalf("EgressReasonCode(%v) = %q, want %q", tc.err, got, tc.want)
			}
		})
	}
}

// The runner hands dropped/invalid scope entries back with the exec result so
// the panel can warn that the applied policy is narrower than the configured one.
func TestRunnerExecReturnsDroppedScope(t *testing.T) {
	rs, err := NewRunnerServer("token", "test", newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	body := `{"argv":["true"],"scope_domains":["ok.example","bad domain with spaces"],"scope_cidrs":["10.0.0.0/8","not-a-cidr"]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/tasks/7/exec", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer token")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got ExecResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.DroppedScope) == 0 {
		t.Fatalf("dropped scope entries not returned: %+v", got)
	}
}
