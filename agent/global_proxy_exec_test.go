package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// TestExecInSandboxCarriesEgressUpstream pins the two properties of the exec
// wire the per-task proxy depends on: the operator's transport travels to the
// runner (which hands it only to the per-task egress proxy), and the worker's
// exec env stays clean — the panel's own proxy settings must never leak into
// the task (sandbox.FilterPanelEnv is the enforcement point).

type upstreamCaptureRunner struct {
	taskID string
	req    sandbox.ExecRequest
}

func (c *upstreamCaptureRunner) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	c.taskID, c.req = taskID, req
	return sandbox.ExecResponse{ExitCode: 0}, nil
}

func TestExecInSandboxCarriesEgressUpstream(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	r := &upstreamCaptureRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: r})
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:         "42",
		TaskDir:        "/data/tasks/42",
		EgressUpstream: "http://usr:pw@proxy.corp:3128",
	})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 0,
		[]string{"HTTP_PROXY=http://elsewhere.example", "LANG=en"}); err != nil {
		t.Fatal(err)
	}
	if r.taskID != "42" {
		t.Fatalf("taskID = %q, want 42", r.taskID)
	}
	if r.req.EgressUpstream != "http://usr:pw@proxy.corp:3128" {
		t.Fatalf("EgressUpstream = %q; the transport must reach the runner", r.req.EgressUpstream)
	}
	if _, ok := r.req.Env["HTTP_PROXY"]; ok {
		t.Fatal("panel HTTP_PROXY must not reach the worker exec env")
	}
	if r.req.Env["LANG"] != "en" {
		t.Fatalf("ordinary panel env must survive the filter: %v", r.req.Env)
	}
}
