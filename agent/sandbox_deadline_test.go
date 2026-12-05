package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mkilijanek/artex/sandbox"
)

// A caller-side deadline must fail that one exec and must not pause the task; a
// runner that cannot be reached must still fail closed and call OnUnavailable.
func TestExecInSandboxDeadlineIsNotRunnerUnavailable(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // healthy runner, command outlives the caller deadline
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer slow.Close()
	defer close(release)

	paused := 0
	run := func(base string, ctx context.Context) error {
		SetSandboxExecutor(&SandboxExecutor{
			Mode:          sandbox.ModeRequired,
			Runner:        sandbox.NewClient(base, "tok"),
			OnUnavailable: func(string, error) { paused++ },
		})
		t.Cleanup(func() { SetSandboxExecutor(nil) })
		ctx = WithSandboxRunInfo(ctx, SandboxRunInfo{TaskID: "7"})
		_, err := ExecInSandbox(ctx, []string{"sleep", "999"}, "", 1000, nil)
		return err
	}

	dctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := run(slow.URL, dctx)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err=%v, want context deadline", err)
	}
	if sandbox.IsUnavailable(err) || paused != 0 {
		t.Fatalf("caller deadline treated as unavailable (unavailable=%v pauses=%d)", sandbox.IsUnavailable(err), paused)
	}

	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	if err := run(slow.URL, cctx); sandbox.IsUnavailable(err) || paused != 0 {
		t.Fatalf("caller cancel treated as unavailable: %v pauses=%d", err, paused)
	}

	// Refused connection with a live context: still unavailable, still pauses.
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	err = run(url, context.Background())
	if !errors.Is(err, sandbox.ErrRunnerUnavailable) || paused != 1 {
		t.Fatalf("refused connection: err=%v pauses=%d, want unavailable and 1 pause", err, paused)
	}
}
