package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/mkilijanek/artex/sandbox"
)

type scopeErrRunner struct{ calls int }

func (r *scopeErrRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.calls++
	return sandbox.ExecResponse{}, nil
}

// An unresolved egress scope must refuse the exec before it reaches the runner and
// leave the panel-side egress policy denying every host, even one in the lists.
func TestSandboxScopeErrFailsClosed(t *testing.T) {
	runner := &scopeErrRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	scopeErr := errors.New("scope query failed")
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "7",
		ScopeDomains: []string{"example.test"},
		ScopeErr:     scopeErr,
	})
	_, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil)
	if err == nil || !errors.Is(err, scopeErr) {
		t.Fatalf("ExecInSandbox err=%v, want wrapped scope error", err)
	}
	if sandbox.IsUnavailable(err) {
		t.Fatalf("scope failure must not read as runner-unavailable: %v", err)
	}
	if runner.calls != 0 {
		t.Fatalf("runner reached %d times with an unresolved scope", runner.calls)
	}
	if err := SandboxEgressPolicy(ctx).CheckURL(ctx, "http://example.test/"); err == nil {
		t.Fatal("egress policy allowed a host with an unresolved scope")
	}

	ok := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "7", ScopeDomains: []string{"example.test"}})
	if _, err := ExecInSandbox(ok, []string{"true"}, "", 1000, nil); err != nil {
		t.Fatalf("resolved scope refused: %v", err)
	}
}
