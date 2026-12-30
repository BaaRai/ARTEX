package sandbox

import (
	"context"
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

func TestEgressUpstreamRetryRemovesProxyLeftBehind(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")

	if err := b.SetEgressUpstreamProxy(context.Background(), "socks5://proxy.example:1080"); err == nil {
		t.Fatal("the first apply succeeded even though the old proxy could not be removed")
	}
	f.mu.Lock()
	f.deleteCode["artex-egress-t1"] = 0
	f.mu.Unlock()
	if err := b.SetEgressUpstreamProxy(context.Background(), "socks5://proxy.example:1080"); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if !f.seen("DELETE /containers/artex-egress-t1") {
		t.Fatal("the retry did not remove the proxy left behind")
	}
	var deletes int
	f.mu.Lock()
	for _, call := range f.calls {
		if call == "DELETE /containers/artex-egress-t1" {
			deletes++
		}
	}
	f.mu.Unlock()
	if deletes < 2 {
		t.Fatalf("proxy removal attempts = %d, want the failed removal retried", deletes)
	}
}

func TestEgressUpstreamRetryLeavesReplacedProxyAlone(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	t2 := seedTask(b, "t2", "worker-2", "proxy-2", "artex-task-t2")

	const next = "socks5://proxy.example:1080"
	if err := b.SetEgressUpstreamProxy(context.Background(), next); err == nil {
		t.Fatal("the first apply succeeded even though one proxy could not be removed")
	}
	// The task whose old proxy was removed has already rebuilt one for the new upstream.
	t2.cleanupMu.Lock()
	t2.proxyID = "proxy-2b"
	t2.proxyUpstream = upstreamFingerprint(next)
	t2.cleanupMu.Unlock()

	f.mu.Lock()
	f.deleteCode["artex-egress-t1"] = 0
	before := len(f.calls)
	f.mu.Unlock()
	if err := b.SetEgressUpstreamProxy(context.Background(), next); err != nil {
		t.Fatalf("retry: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, call := range f.calls[before:] {
		if call == "DELETE /containers/artex-egress-t2" {
			t.Fatal("the retry removed a proxy that already used the new upstream")
		}
	}
	if t2.proxyID != "proxy-2b" {
		t.Fatalf("replacement proxy = %q", t2.proxyID)
	}
}

func TestEgressUpstreamSwitchRemovesProxyBuiltForTheOldUpstream(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	t1 := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	t1.proxyUpstream = upstreamFingerprint("socks5://old.example:1080")

	if err := b.SetEgressUpstreamProxy(context.Background(), "socks5://new.example:1080"); err != nil {
		t.Fatalf("switch: %v", err)
	}
	if !f.seen("DELETE /containers/artex-egress-t1") {
		t.Fatal("the switch left the proxy built for the old upstream")
	}
	if t1.proxyID != "" {
		t.Fatalf("old proxy still tracked: %q", t1.proxyID)
	}
}

func TestEgressUpstreamRestoreRemovesRecoveredProxyWithUnknownRoute(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	// Recover records the proxy and does not learn its upstream. An empty
	// fingerprint here means unknown, not known direct egress.
	t1 := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	t1.proxyUpstreamUnknown = true

	if err := b.SetEgressUpstreamProxy(context.Background(), "socks5://proxy.example:1080"); err == nil {
		t.Fatal("apply succeeded even though the recovered proxy could not be removed")
	}
	f.mu.Lock()
	f.deleteCode["artex-egress-t1"] = 0
	f.calls = nil
	f.mu.Unlock()
	if err := b.RestoreStartupEgressUpstream(context.Background()); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if !f.seen("DELETE /containers/artex-egress-t1") {
		t.Fatal("restore left a recovered proxy whose upstream is unknown")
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

// A proxy that could not be removed is not a validation failure: the new
// upstream is already active for new proxies, so the runner answers 503 with
// a message that separates the saved value from the pending removal.
func TestEgressUpstreamRemovalFailureIsNotABadRequest(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	rs, err := NewRunnerServer("tok-egress", "test", b)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPut, "/v1/egress-upstream-proxy",
		strings.NewReader(`{"proxy":"socks5://proxy.example:1080"}`))
	req.Header.Set("Authorization", "Bearer tok-egress")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status %d, want 503: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "was saved") {
		t.Fatalf("the message does not say the value was saved: %s", rec.Body.String())
	}
	if !b.EgressUpstreamProxyConfigured() {
		t.Fatal("the upstream was not applied for new proxies")
	}
	if !b.egressRemovalPending {
		t.Fatal("the pending removal was not recorded")
	}

	// A validation failure is still a 400.
	req = httptest.NewRequest(http.MethodPut, "/v1/egress-upstream-proxy",
		strings.NewReader(`{"proxy":"http://127.0.0.1:8080"}`))
	req.Header.Set("Authorization", "Bearer tok-egress")
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	rs.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("validation status %d, want 400: %s", rec.Code, rec.Body.String())
	}
}
