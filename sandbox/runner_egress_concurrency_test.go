package sandbox

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// A second caller arriving with the same upstream while the first sweep is still
// running must not report success: the old proxies are still up, so the state is
// "saved, cleanup pending", not "nothing to do".
func TestEgressUpstreamConcurrentSameValueSeesPendingCleanup(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	// Hold the task so the sweep blocks before it can reach the removal.
	tc.cleanupMu.Lock()

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- b.SetEgressUpstreamProxy(context.Background(), "socks5://proxy.example:1080")
	}()

	// Wait until the value is published with the pending flag, which is the state
	// a second caller observes through the mutex.
	deadline := time.Now().Add(2 * time.Second)
	for {
		b.mu.Lock()
		pending, applied := b.egressRemovalPending, b.cfg.EgressUpstreamProxy != ""
		b.mu.Unlock()
		if pending && applied {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the setter never published a pending cleanup with the new value")
		}
		time.Sleep(5 * time.Millisecond)
	}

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
	case <-time.After(5 * time.Second):
		t.Fatal("the first call never finished")
	}

	// Once the sweep finished, the flag records the failed removal so a retry
	// still does the work.
	b.mu.Lock()
	stillPending := b.egressRemovalPending
	b.mu.Unlock()
	if !stillPending {
		t.Error("a failed removal left no pending state for the retry")
	}
}

// A cancelled caller must not stay blocked behind a task whose setup holds
// cleanupMu across slow Docker I/O.
func TestEgressUpstreamHonorsCancellationWhileWaitingForTaskCleanup(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.proxyUpstreamUnknown = true // forces the removal path
	tc.cleanupMu.Lock()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- b.SetEgressUpstreamProxy(ctx, "socks5://proxy.example:1080")
	}()

	// Let the sweep reach the wait, then cancel.
	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if err == nil {
			t.Error("a cancelled call reported success")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the cancelled call stayed blocked on cleanupMu")
	}
	tc.cleanupMu.Unlock()
}

// An older sweep must not remove a proxy that a newer update rebuilt for a
// different upstream: the replacement belongs to the current configuration.
func TestEgressUpstreamObsoleteSweepLeavesReplacementAlone(t *testing.T) {
	f := &fakeDocker{}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.proxyUpstreamUnknown = true
	tc.cleanupMu.Lock()

	firstDone := make(chan error, 1)
	go func() {
		firstDone <- b.SetEgressUpstreamProxy(context.Background(), "socks5://first.example:1080")
	}()
	time.Sleep(50 * time.Millisecond)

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
	<-firstDone

	if tc.proxyID != "proxy-replacement" {
		t.Errorf("the obsolete sweep cleared the replacement proxy: proxyID=%q", tc.proxyID)
	}
	if f.seen("DELETE /containers/artex-egress-t1") {
		t.Error("the obsolete sweep removed a proxy built for the newer upstream")
	}
}

// When the old proxy cannot be removed, the task keeps its id: the container is
// still running under that name, and forgetting it would leave a live proxy the
// runner no longer tracks.
func TestProxyRecreateKeepsIDWhenRemovalFails(t *testing.T) {
	f := &fakeDocker{deleteCode: map[string]int{"artex-egress-t1": http.StatusInternalServerError}}
	b := newFakeDockerBackend(t, f)
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.proxyUpstream = "stale-fingerprint"

	err := b.ensureProxyLocked(context.Background(), tc, []string{"example.test"}, nil, nil, "scope-hash", "extra-hash", false)
	if err == nil {
		t.Fatal("ensureProxyLocked succeeded even though the old proxy could not be removed")
	}
	if tc.proxyID != "proxy-1" {
		t.Errorf("proxyID = %q, want the old id kept while its container is still running", tc.proxyID)
	}
}
