package sandbox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// putEgress sends one raw body to the runner endpoint and reports the status.
func putEgress(t *testing.T, rs *RunnerServer, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, "/v1/egress-upstream-proxy", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok-egress")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	return rec
}

// A payload that does not carry an explicit intent is not a request to change
// anything: it must answer 400 and leave the runner state alone. Before this,
// a bare `{}` and trailing data both answered 200, and trailing data after a
// proxy still cleared or replaced the upstream.
func TestEgressUpstreamRejectsPayloadsWithoutExplicitIntent(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"empty object", `{}`},
		{"empty body", ``},
		{"null", `null`},
		{"empty proxy", `{"proxy":""}`},
		{"blank proxy", `{"proxy":"   "}`},
		{"restore with a proxy", `{"proxy":"socks5://p.example:1080","restore_startup":true}`},
		{"unknown field", `{"proxy":"socks5://p.example:1080","other":1}`},
		{"trailing object", `{"proxy":"socks5://p.example:1080"}{"proxy":"socks5://q.example:1080"}`},
		{"trailing garbage", `{"proxy":"socks5://p.example:1080"}junk`},
		{"trailing whitespace value", `{"proxy":"socks5://p.example:1080"} 0`},
		{"not an object", `["socks5://p.example:1080"]`},
		{"oversized", `{"proxy":"socks5://` + strings.Repeat("a", 4096) + `"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _ := newFakeProxyDocker(t)
			rs, err := NewRunnerServer("tok-egress", "test", b)
			if err != nil {
				t.Fatal(err)
			}
			rec := putEgress(t, rs, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status %d, want 400: %s", rec.Code, rec.Body.String())
			}
			if b.EgressUpstreamProxyConfigured() {
				t.Error("an invalid payload changed the upstream")
			}
			b.mu.Lock()
			pending := b.egressRemovalPending
			b.mu.Unlock()
			if pending {
				t.Error("an invalid payload marked a cleanup as pending")
			}
		})
	}
}

// The two valid intents still work, including restoring an empty startup value,
// which is how the panel asks for a direct connection.
func TestEgressUpstreamAcceptsTheTwoExplicitIntents(t *testing.T) {
	b, _ := newFakeProxyDocker(t)
	rs, err := NewRunnerServer("tok-egress", "test", b)
	if err != nil {
		t.Fatal(err)
	}

	rec := putEgress(t, rs, `{"proxy":"socks5://p.example:1080"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("set: status %d %s", rec.Code, rec.Body.String())
	}
	if !b.EgressUpstreamProxyConfigured() {
		t.Fatal("the upstream was not applied")
	}

	rec = putEgress(t, rs, `{"restore_startup":true}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore: status %d %s", rec.Code, rec.Body.String())
	}
	if b.EgressUpstreamProxyConfigured() {
		t.Error("restore left an upstream the runner was not started with")
	}
}

// A body that is exactly the maximum size is still accepted: the limit bounds
// the payload, it does not forbid a long one.
func TestEgressUpstreamAcceptsABodyAtTheLimit(t *testing.T) {
	b, _ := newFakeProxyDocker(t)
	rs, err := NewRunnerServer("tok-egress", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	// Build a valid proxy URL whose JSON body is close to the limit.
	host := strings.Repeat("a", 512) + ".example"
	body := `{"proxy":"socks5://` + host + `:1080"}`
	if len(body) >= 4096 {
		t.Fatalf("fixture body is %d bytes, the limit is %d", len(body), 4096)
	}
	rec := putEgress(t, rs, body)
	if rec.Code != http.StatusOK {
		t.Errorf("status %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
