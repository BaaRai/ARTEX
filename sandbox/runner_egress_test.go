package sandbox

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEgressUpstreamUpdateDoesNotEchoTheProxy(t *testing.T) {
	const secret = "socks5://opuser:s3cr3tpass@127.0.0.1:1080"
	b, _ := newFakeProxyDocker(t)
	rs, err := NewRunnerServer("tok-egress", "test", b)
	if err != nil {
		t.Fatal(err)
	}

	put := func(body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/v1/egress-upstream-proxy", strings.NewReader(body))
		if auth {
			req.Header.Set("Authorization", "Bearer tok-egress")
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		rs.Handler().ServeHTTP(rec, req)
		return rec
	}

	rec := put(`{"proxy":"socks5://proxy.example:1080"}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("set status %d: %s", rec.Code, rec.Body.String())
	}
	if !b.EgressUpstreamProxyConfigured() {
		t.Fatal("runner did not keep the upstream")
	}

	rec = put(`{"proxy":"`+secret+`"}`, true)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("loopback proxy status %d, want 400", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "s3cr3tpass") || strings.Contains(rec.Body.String(), "opuser") {
		t.Fatalf("error echoed the proxy: %s", rec.Body.String())
	}
	if !b.EgressUpstreamProxyConfigured() {
		t.Fatal("a refused proxy replaced the one already applied")
	}

	rec = put(`{"restore_startup":true}`, true)
	if rec.Code != http.StatusOK {
		t.Fatalf("restore status %d: %s", rec.Code, rec.Body.String())
	}
	if b.EgressUpstreamProxyConfigured() {
		t.Fatal("restore left an upstream the runner was not started with")
	}

	rec = put(`{"proxy":"socks5://proxy.example:1080"}`, false)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401", rec.Code)
	}
	if b.EgressUpstreamProxyConfigured() {
		t.Fatal("unauthenticated request changed the upstream")
	}
}

func TestEgressUpstreamRefusedWhenBackendCannotChangeIt(t *testing.T) {
	rs, err := NewRunnerServer("tok-egress", "test", newFakeBackend())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPut, "/v1/egress-upstream-proxy", strings.NewReader(`{"proxy":"socks5://proxy.example:1080"}`))
	req.Header.Set("Authorization", "Bearer tok-egress")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("status %d, want 409: %s", rec.Code, rec.Body.String())
	}
}
