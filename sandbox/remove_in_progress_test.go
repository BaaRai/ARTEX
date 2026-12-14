package sandbox

import (
	"context"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestKillAcceptsInFlightWorkerRemoval covers a second DELETE during an
// in-flight container removal. Docker returned HTTP 409 with
// "removal of container ... is already in progress". The runner returned that
// as an error, answered HTTP 500, and the panel classified the runner as
// unavailable and paused a healthy task. The in-flight removal is idempotent
// success once the container is gone.
func TestKillAcceptsInFlightWorkerRemoval(t *testing.T) {
	var polls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/exec"):
			// The proc-scan kill cannot reach the container: force removal.
			w.WriteHeader(http.StatusInternalServerError)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/containers/"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"removal of container artex-egress-1001 is already in progress"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json"):
			// The other client's removal is still finishing on the first poll,
			// then the container is gone.
			if polls.Add(1) < 2 {
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	b := newFakeDockerBackend(t, h)
	tc := seedTask(b, "t1", "dead-worker", "proxy-1", "artex-task-t1")

	if err := b.Kill(context.Background(), "t1"); err != nil {
		t.Fatalf("Kill: %v (status in progress must wait, not fail)", err)
	}
	if tc.workerID != "" {
		t.Fatalf("workerID not cleared after the in-flight removal proved the container gone: %q", tc.workerID)
	}
	if polls.Load() < 2 {
		t.Fatalf("the in-flight removal was not waited for (polls=%d)", polls.Load())
	}
}

// TestRemoveContainerReportsOtherConflicts keeps the distinction: a 409 that is
// not an in-flight removal (or "marked for removal") is still an error, so the
// caller keeps state for a retry.
func TestRemoveContainerReportsOtherConflicts(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"message":"some other conflict"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})
	b := newFakeDockerBackend(t, h)
	if err := b.removeContainer(context.Background(), "c1"); err == nil || !strings.Contains(err.Error(), "HTTP 409") {
		t.Fatalf("removeContainer = %v, want the 409 reported", err)
	}
}

// TestWaitContainerGoneGivesUp keeps cleanup fail-closed: when the container
// never disappears, the wait returns an error rather than claiming success.
func TestWaitContainerGoneGivesUp(t *testing.T) {
	old := removalWait
	removalWait = 150 * time.Millisecond
	t.Cleanup(func() { removalWait = old })
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/json") {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	b := newFakeDockerBackend(t, h)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := b.removeContainer(ctx, "c1"); err != nil {
		t.Fatalf("204 remove: %v", err)
	}
	if err := b.waitContainerGone(ctx, "c1"); err == nil || !strings.Contains(err.Error(), "still in progress") {
		t.Fatalf("waitContainerGone = %v, want the timeout", err)
	}
}

// TestContainerRemovalInProgressMatchesOnlyInFlightRemovals pins the two Docker
// conflict bodies that mean "another client is removing it".
func TestContainerRemovalInProgressMatchesOnlyInFlightRemovals(t *testing.T) {
	for _, body := range []string{
		`{"message":"removal of container artex-egress-1001 is already in progress"}`,
		`{"message":"container is marked for removal"}`,
	} {
		if !containerRemovalInProgress(body) {
			t.Errorf("matched as conflict: %s", body)
		}
	}
	for _, body := range []string{`{"message":"some other conflict"}`, ``, `conflict`} {
		if containerRemovalInProgress(body) {
			t.Errorf("misclassified as in-flight removal: %s", body)
		}
	}
}
