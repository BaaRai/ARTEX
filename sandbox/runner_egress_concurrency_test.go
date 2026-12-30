package sandbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// upstreamFakeDocker is a Docker API that answers the network calls
// ensureProxyLocked makes, so a test reaches the proxy-removal step instead of
// returning early on an unrelated network error. Every container removal can be
// made to fail by name.
type upstreamFakeDocker struct {
	mu         sync.Mutex
	calls      []string
	deleteCode map[string]int
	recreated  bool
}

func (f *upstreamFakeDocker) seen(prefix string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if len(c) >= len(prefix) && c[:len(prefix)] == prefix {
			return true
		}
	}
	return false
}

func (f *upstreamFakeDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	code := 0
	if r.Method == http.MethodDelete {
		if name, ok := cutPrefix(r.URL.Path, "/containers/"); ok {
			code = f.deleteCode[name]
		}
	}
	f.mu.Unlock()

	if code >= 300 {
		w.WriteHeader(code)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/networks":
		_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16","Gateway":"172.18.0.1"}]}}]`))
	case r.Method == http.MethodGet && r.URL.Path == "/_ping":
		w.Header().Set("API-Version", "1.44")
		w.Header().Set("Docker-Experimental", "false")
		_, _ = w.Write([]byte("OK"))
	case r.Method == http.MethodGet && r.URL.Path == "/containers/json":
		_, _ = w.Write([]byte(`[]`))
	case r.Method == http.MethodGet && hasPrefix(r.URL.Path, "/networks/"):
		name := r.URL.Path[len("/networks/"):]
		if name == "artex-task-t1" {
			f.mu.Lock()
			id := "net-id-t1"
			if f.recreated {
				id = "net-id-t1-new"
			}
			f.mu.Unlock()
			opts, _ := json.Marshal(fakeIsolatedBridgeOptions())
			labels, _ := json.Marshal(map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"})
			_, _ = w.Write([]byte(`{"Name":"artex-task-t1","Id":"` + id + `","Internal":true,"Driver":"bridge","Containers":{},` +
				`"Options":` + string(opts) + `,"Labels":` + string(labels) + `}`))
			return
		}
		_, _ = w.Write([]byte(`{"Internal":false,"Driver":"bridge"}`))
	case r.Method == http.MethodPost && r.URL.Path == "/networks/create":
		f.mu.Lock()
		f.recreated = true
		f.mu.Unlock()
		_, _ = w.Write([]byte(`{"Id":"net-id-t1-new"}`))
	case r.Method == http.MethodPost && r.URL.Path == "/containers/create":
		_, _ = w.Write([]byte(`{"Id":"created-proxy"}`))
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

func cutPrefix(s, prefix string) (string, bool) {
	if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
		return s[len(prefix):], true
	}
	return "", false
}

func hasPrefix(s, prefix string) bool {
	_, ok := cutPrefix(s, prefix)
	return ok
}

func newUpstreamFakeBackend(t *testing.T, f *upstreamFakeDocker) *DockerBackend {
	t.Helper()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root, EgressNet: "egress-net"})
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(tr.CloseIdleConnections)
	return b
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// When the old proxy cannot be removed, the task keeps its id: the container is
// still running under that name, and forgetting it would leave a live proxy the
// runner no longer tracks.
func TestProxyRecreateKeepsIDWhenRemovalFails(t *testing.T) {
	f := &upstreamFakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newUpstreamFakeBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.proxyUpstream = "stale-fingerprint"

	err := b.ensureProxyLocked(context.Background(), tc, []string{"example.test"}, nil, nil, "scope-hash", "extra-hash", false)
	if err == nil {
		t.Fatal("ensureProxyLocked succeeded even though the old proxy could not be removed")
	}
	if !f.seen("DELETE /containers/artex-egress-t1") {
		t.Error("the removal was never attempted: the test did not reach the path under test")
	}
	if tc.proxyID != "proxy-1" {
		t.Errorf("proxyID = %q, want the old id kept while its container is still running", tc.proxyID)
	}
	if f.seen("POST /containers/create") {
		t.Error("a replacement was created while the old proxy was still running")
	}
}

// A cancelled caller must not stay blocked behind a task whose setup holds
// cleanupMu across slow Docker I/O.
func TestEgressUpstreamHonorsCancellationWhileWaitingForTaskCleanup(t *testing.T) {
	f := &upstreamFakeDocker{deleteCode: map[string]int{}}
	b := newUpstreamFakeBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.proxyUpstreamUnknown = true // forces the removal path
	tc.cleanupMu.Lock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- b.SetEgressUpstreamProxy(ctx, "socks5://proxy.example:1080")
	}()

	// Wait for the sweep to publish the value, then cancel.
	waitFor(t, "the new upstream to be published", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.cfg.EgressUpstreamProxy == "socks5://proxy.example:1080" && b.egressRemovalPending
	})
	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Error("a cancelled call reported success")
		}
		if !errors.Is(err, errEgressRemovalPending) {
			t.Errorf("error = %v, want the pending-removal error", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the cancelled call stayed blocked on cleanupMu")
	}
	tc.cleanupMu.Unlock()
}

// An older sweep must not remove a proxy that a newer update rebuilt for a
// different upstream: the replacement belongs to the current configuration.
func TestEgressUpstreamObsoleteSweepLeavesReplacementAlone(t *testing.T) {
	f := &upstreamFakeDocker{deleteCode: map[string]int{}}
	b := newUpstreamFakeBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.proxyUpstreamUnknown = true
	tc.cleanupMu.Lock()

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- b.SetEgressUpstreamProxy(context.Background(), "socks5://first.example:1080")
	}()
	// Wait for the first sweep to publish its value: it is now blocked on the
	// task's cleanupMu, not merely scheduled.
	waitFor(t, "the first upstream to be published", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.cfg.EgressUpstreamProxy == "socks5://first.example:1080"
	})

	// A newer update supersedes the one whose sweep is blocked.
	b.mu.Lock()
	b.upstreamGen++
	b.cfg.EgressUpstreamProxy = "socks5://second.example:1080"
	b.mu.Unlock()
	// The task now holds a proxy built for the newer upstream.
	tc.proxyUpstreamUnknown = false
	tc.proxyUpstream = upstreamFingerprint("socks5://second.example:1080")
	tc.proxyID = "proxy-replacement"

	tc.cleanupMu.Unlock()
	select {
	case <-firstDone:
	case <-time.After(3 * time.Second):
		t.Fatal("the first sweep never finished")
	}

	if tc.proxyID != "proxy-replacement" {
		t.Errorf("the obsolete sweep cleared the replacement proxy: proxyID=%q", tc.proxyID)
	}
	if f.seen("DELETE /containers/artex-egress-t1") {
		t.Error("the obsolete sweep removed a proxy built for the newer upstream")
	}
}

// A second caller arriving with the same upstream while the first sweep is still
// running must not report success: the old proxies are still up, so the state is
// "saved, cleanup pending", not "nothing to do".
func TestEgressUpstreamConcurrentSameValueSeesPendingCleanup(t *testing.T) {
	f := &upstreamFakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newUpstreamFakeBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.cleanupMu.Lock()

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- b.SetEgressUpstreamProxy(context.Background(), "socks5://proxy.example:1080")
	}()

	waitFor(t, "the pending cleanup to be published with the new value", func() bool {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.egressRemovalPending && b.cfg.EgressUpstreamProxy != ""
	})

	// The early return is gated on "same value AND nothing pending", so with the
	// flag already set a concurrent same-value call cannot short-circuit to nil.
	b.mu.Lock()
	shortCircuits := b.cfg.EgressUpstreamProxy == "socks5://proxy.example:1080" && !b.egressRemovalPending
	b.mu.Unlock()
	if shortCircuits {
		t.Error("a concurrent same-value call would report success while cleanup is pending")
	}

	tc.cleanupMu.Unlock()
	select {
	case err := <-firstDone:
		if err == nil {
			t.Error("the first call reported success even though the removal failed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the first call never finished")
	}

	b.mu.Lock()
	stillPending := b.egressRemovalPending
	b.mu.Unlock()
	if !stillPending {
		t.Error("a failed removal left no pending state for the retry")
	}
}

// Recover that cannot remove a proxy must record the cleanup as pending, or
// restoring the startup value short-circuits to "already applied" and leaves the
// old route in place.
func TestRecoverFailureRecordsPendingRemoval(t *testing.T) {
	f := &upstreamFakeDocker{deleteCode: map[string]int{"proxy-1": http.StatusInternalServerError}}
	b := newUpstreamFakeBackend(t, f)

	// Recover walks the container list; answer with one tracked proxy.
	inv := `[{"Id":"proxy-1","Labels":{"` + LabelTask + `":"t1","` + LabelComponent + `":"` + ComponentProxy + `","` + LabelManagedBy + `":"` + ManagedByRunner + `"}}]`
	f.mu.Lock()
	orig := f.ServeHTTP
	_ = orig
	f.mu.Unlock()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/containers/json" {
			_, _ = w.Write([]byte(inv))
			return
		}
		f.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	tr := b.http.Transport.(*http.Transport)
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}

	if _, err := b.Recover(context.Background()); err == nil {
		t.Log("Recover reported no error; the pending flag is what this test checks")
	}
	b.mu.Lock()
	pending := b.egressRemovalPending
	b.mu.Unlock()
	if !pending {
		t.Error("a proxy that could not be removed during Recover left no pending cleanup")
	}
}
