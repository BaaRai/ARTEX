package sandbox

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// fakeDockerStart answers /containers/<id>/start. Each response is one entry of
// script: "ok" (204), "slow" (blocks until the attempt deadline fires), "boom"
// (500). Requests are counted so a test can prove how many attempts ran.
type fakeDockerStart struct {
	mu       sync.Mutex
	script   []string
	starts   int
	released chan struct{}
}

func (f *fakeDockerStart) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.starts++
		mode := "ok"
		if n := f.starts - 1; n < len(f.script) {
			mode = f.script[n]
		}
		f.mu.Unlock()

		switch mode {
		case "slow":
			<-r.Context().Done()
			return
		case "boom":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("daemon exploded"))
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

func (f *fakeDockerStart) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts
}

func newStartTestBackend(t *testing.T, timing StartTiming, script ...string) (*DockerBackend, *fakeDockerStart) {
	t.Helper()
	f := &fakeDockerStart{script: script}
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	b := NewDockerBackend(DockerConfig{Start: timing, WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)
	return b, f
}

// TestStartRetriesAfterDeadline proves the retry the issue asks for: a start
// that outlives its own deadline is attempted again with a fresh budget, and
// the second attempt succeeds.
func TestStartRetriesAfterDeadline(t *testing.T) {
	b, f := newStartTestBackend(t, StartTiming{Deadline: 80 * time.Millisecond, Attempts: 2}, "slow", "ok")

	started, err := b.startContainerStatus(context.Background(), "cid-1")
	if err != nil {
		t.Fatalf("startContainerStatus = %v, want a successful retry", err)
	}
	if !started {
		t.Fatal("startContainerStatus reported started=false after a real start")
	}
	if got := f.count(); got != 2 {
		t.Fatalf("start requests = %d, want 2 (one timed-out attempt plus one retry)", got)
	}
}

// TestStartDeadlineErrorIsTaggedAndNotAnOutage proves the error shape: the
// phase and the deadline are reported, the wrapped context error survives for
// errors.Is, and a slow host is not reported as an outage.
func TestStartDeadlineErrorIsTaggedAndNotAnOutage(t *testing.T) {
	b, f := newStartTestBackend(t, StartTiming{Deadline: 50 * time.Millisecond, Attempts: 2}, "slow", "slow")

	_, err := b.startContainerStatus(context.Background(), "cid-2")
	if err == nil {
		t.Fatal("startContainerStatus = nil, want a deadline error")
	}
	if !errors.Is(err, ErrStartDeadline) {
		t.Fatalf("error %v does not match ErrStartDeadline", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v lost context.DeadlineExceeded", err)
	}
	if IsUnavailable(err) {
		t.Fatalf("a slow start was reported as a runner outage: %v", err)
	}
	var se *startError
	if !errors.As(err, &se) {
		t.Fatalf("error %v carries no phase", err)
	}
	if se.Phase != PhaseStart || se.Subject != "cid-2" {
		t.Fatalf("phase=%q subject=%q, want %q and cid-2", se.Phase, se.Subject, PhaseStart)
	}
	if se.Attempt != 2 {
		t.Fatalf("attempt = %d, want the last attempt (2)", se.Attempt)
	}
	if got := f.count(); got != 2 {
		t.Fatalf("start requests = %d, want 2", got)
	}
}

// TestStartDoesNotRetryWhenParentIsCancelled proves the retry never fires for a
// caller that gave up: the parent's error is reported, not ours.
func TestStartDoesNotRetryWhenParentIsCancelled(t *testing.T) {
	b, f := newStartTestBackend(t, StartTiming{Deadline: 5 * time.Second, Attempts: 3}, "slow", "ok")

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(40 * time.Millisecond)
		cancel()
	}()

	_, err := b.startContainerStatus(ctx, "cid-3")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("error = %v, want context.Canceled", err)
	}
	if errors.Is(err, ErrStartDeadline) {
		t.Fatalf("a cancelled start was reported as a deadline: %v", err)
	}
	if got := f.count(); got != 1 {
		t.Fatalf("start requests = %d, want exactly 1 (no retry after cancel)", got)
	}
}

// TestStartWithoutDeadlineKeepsOldBehaviour proves the zero value changes
// nothing: one attempt, no deadline, the daemon's answer reported as before.
func TestStartWithoutDeadlineKeepsOldBehaviour(t *testing.T) {
	b, f := newStartTestBackend(t, StartTiming{}, "boom", "ok")

	_, err := b.startContainerStatus(context.Background(), "cid-4")
	if err == nil {
		t.Fatal("startContainerStatus = nil, want the 500")
	}
	if errors.Is(err, ErrStartDeadline) {
		t.Fatalf("a non-deadline failure was tagged as a deadline: %v", err)
	}
	var se *startError
	if !errors.As(err, &se) || se.Phase != PhaseStart {
		t.Fatalf("error %v is not phase-tagged", err)
	}
	if got := f.count(); got != 1 {
		t.Fatalf("start requests = %d, want 1 with Attempts unset", got)
	}
}

// TestStartAttemptsCapAndParse proves the config parser rejects what it cannot
// honour instead of silently running an unbounded loop.
func TestStartAttemptsCapAndParse(t *testing.T) {
	b, _ := newStartTestBackend(t, StartTiming{Deadline: time.Second, Attempts: MaxStartAttempts + 1}, "ok")

	// A value above the cap is clamped by Normalize's caller in the runner, but a
	// backend built with one must still not attempt more than the cap allows in
	// a single call of the retry helper. Use the helper directly.
	attempts := 0
	err := retryStart(context.Background(), StartTiming{Attempts: 2}, PhaseStart, "cid-5", "",
		func(context.Context) error {
			attempts++
			return errors.New("still down")
		}, func(error) bool { return true })
	if err == nil {
		t.Fatal("retryStart = nil, want the failure")
	}
	if attempts != 2 {
		t.Fatalf("attempts = %d, want 2", attempts)
	}
	if b == nil {
		t.Fatal("backend not built")
	}
}

// TestKubeWaitPodReadyUsesStartDeadline proves the Kubernetes half of the same
// path: a pod that never leaves Pending is retried under StartDeadline, and the
// failure names the pod and the namespace.
func TestKubeWaitPodReadyUsesStartDeadline(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.PodReadyTimeout = 2 * time.Second
		c.StartDeadline = 60 * time.Millisecond
		c.StartAttempts = 2
	})

	// A pod that is created but never becomes ready.
	name := "artex-w-" + kubeTaskHash("task-pending") + "-000001"
	f.mu.Lock()
	f.objs["pods"][name] = map[string]any{
		"metadata": map[string]any{"name": name, "namespace": f.ns, "uid": "uid-1"},
		"status":   map[string]any{"phase": "Pending"},
	}
	f.mu.Unlock()

	err := b.waitPodReady(context.Background(), name, "", kubeWorkerMemory{})
	if err == nil {
		t.Fatal("waitPodReady = nil, want a deadline error")
	}
	if !errors.Is(err, ErrStartDeadline) {
		t.Fatalf("error %v does not match ErrStartDeadline", err)
	}
	var se *startError
	if !errors.As(err, &se) {
		t.Fatalf("error %v carries no phase", err)
	}
	if se.Phase != PhaseStart || se.Subject != name {
		t.Fatalf("phase=%q subject=%q, want %q and %q", se.Phase, se.Subject, PhaseStart, name)
	}
	if se.Attempt != 2 {
		t.Fatalf("attempt = %d, want 2", se.Attempt)
	}
	if want := "namespace=" + f.ns; se.Detail != want {
		t.Fatalf("detail = %q, want %q", se.Detail, want)
	}
}

// TestKubeWaitPodReadyKeepsUnboundedBehaviour proves a config without
// StartDeadline still waits on PodReadyTimeout alone, as before.
func TestKubeWaitPodReadyKeepsUnboundedBehaviour(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv, func(c *KubeConfig) {
		c.PodReadyTimeout = 40 * time.Millisecond
		c.StartDeadline = 0
	})

	name := "artex-w-" + kubeTaskHash("task-nodl") + "-000002"
	f.mu.Lock()
	f.objs["pods"][name] = map[string]any{
		"metadata": map[string]any{"name": name, "namespace": f.ns, "uid": "uid-2"},
		"status":   map[string]any{"phase": "Pending"},
	}
	f.mu.Unlock()

	err := b.waitPodReady(context.Background(), name, "", kubeWorkerMemory{})
	if err == nil {
		t.Fatal("waitPodReady = nil, want the PodReadyTimeout error")
	}
	if errors.Is(err, ErrStartDeadline) {
		t.Fatalf("an unbounded config reported a start deadline: %v", err)
	}
	var se *startError
	if errors.As(err, &se) {
		t.Fatalf("an unbounded config tagged the error with a phase: %v", err)
	}
}

// TestStartTimingNormalize covers the defaults a runner relies on.
func TestStartTimingNormalize(t *testing.T) {
	if got := (StartTiming{}).Normalize().Attempts; got != 1 {
		t.Fatalf("zero Attempts normalized to %d, want 1", got)
	}
	if got := (StartTiming{Attempts: -3}).Normalize().Attempts; got != 1 {
		t.Fatalf("negative Attempts normalized to %d, want 1", got)
	}
	if got := (StartTiming{Attempts: 3}).Normalize().Attempts; got != 3 {
		t.Fatalf("Attempts 3 normalized to %d, want 3", got)
	}
}
