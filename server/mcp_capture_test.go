package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// TestTaskMCPCarriesCaptureState pins the panel half of the fix: the MCP
// container reaches targets through the task's egress proxy, so an MCP request
// carries the same capture state an exec request does, and a task whose first
// call is an MCP call starts the recording chain with it.
func TestTaskMCPCarriesCaptureState(t *testing.T) {
	r := &testTaskMCPRunner{}
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "23"})
	state := &sandbox.ExecCapture{CACertPEM: "ca", Token: "token-1"}
	client := &taskMCPClient{runner: r, taskID: "23", name: "fixture", timeout: 1000,
		capture: func() *sandbox.ExecCapture { return state }}
	if _, err := client.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.requests) == 0 {
		t.Fatal("no MCP request recorded")
	}
	if got := r.requests[0].Capture; got == nil || got.Token != "token-1" || got.CACertPEM != "ca" {
		t.Fatalf("MCP request capture = %+v, want the task's capture state", got)
	}
}

// TestTaskMCPWithoutCaptureSendsNone keeps capture off exactly as before: no
// capture field, so the runner leaves the task's proxy unchained.
func TestTaskMCPWithoutCaptureSendsNone(t *testing.T) {
	r := &testTaskMCPRunner{}
	ctx := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "24"})
	client := &taskMCPClient{runner: r, taskID: "24", name: "fixture", timeout: 1000,
		capture: func() *sandbox.ExecCapture { return nil }}
	if _, err := client.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.requests) == 0 {
		t.Fatal("no MCP request recorded")
	}
	if got := r.requests[0].Capture; got != nil {
		t.Fatalf("MCP request capture = %+v, want none while capture is off", got)
	}
}
