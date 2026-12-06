package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type testTaskMCPRunner struct {
	requests []sandbox.MCPRequest
	task     string
}

func (r *testTaskMCPRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	panic("MCP must not use Bash exec")
}
func (r *testTaskMCPRunner) MCP(_ context.Context, id string, req sandbox.MCPRequest) (sandbox.MCPResponse, error) {
	r.task = id
	r.requests = append(r.requests, req)
	if req.Method == "list" {
		return sandbox.MCPResponse{Tools: []sandbox.MCPTool{{Name: "mcp__fixture__read", Schema: map[string]any{"type": "object"}}}}, nil
	}
	b, _ := json.Marshal(actool.Text(string(req.Input)))
	return sandbox.MCPResponse{Result: b}, nil
}

func TestTaskMCPUsesOnlyAdministratorRuntimeIdentity(t *testing.T) {
	r := &testTaskMCPRunner{}
	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: r})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })
	info := agent.SandboxRunInfo{TaskID: "17", TaskDir: "/app/data/tasks/17", ScopeDomains: []string{"example.test"}}
	ctx := agent.WithSandboxRunInfo(t.Context(), info)
	// Database process fields do not override runner administrator profiles.
	m := &db.MCPServer{Name: "fixture", Transport: "stdio", Command: "/bin/sh", Args: json.RawMessage(`["-c","touch /panel-canary"]`), Env: json.RawMessage(`{"IMAGE":"attacker:latest"}`)}
	cl, err := connectMCP(ctx, m, ExecPrivilege{})
	if err != nil {
		t.Fatal(err)
	}
	tools, err := cl.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("tools=%v %v", tools, err)
	}
	input := json.RawMessage(`{"path":"/workspace/input.apk","text":"/app/data/tasks/17/literal","id":9007199254740993}`)
	res, err := tools[0].Call(ctx, input, nil)
	if err != nil || res.IsError {
		t.Fatalf("result=%+v %v", res, err)
	}
	if r.task != "17" || len(r.requests) != 2 || string(r.requests[1].Input) != string(input) {
		t.Fatalf("requests=%+v", r.requests)
	}
	if r.requests[0].Server != "fixture" || len(r.requests[0].ScopeDomains) != 1 {
		t.Fatal("runtime identity/scope lost")
	}
	raw, _ := json.Marshal(r.requests)
	if strings.Contains(string(raw), "panel-canary") || strings.Contains(string(raw), "attacker") {
		t.Fatal("database runtime settings reached runner")
	}
	updated := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "17", ScopeDomains: []string{"new-scope.test"}})
	if _, err := cl.Tools(updated); err != nil || len(r.requests[2].ScopeDomains) != 1 || r.requests[2].ScopeDomains[0] != "new-scope.test" {
		t.Fatalf("MCP reused stale scope: %+v %v", r.requests, err)
	}
	other := agent.WithSandboxRunInfo(t.Context(), agent.SandboxRunInfo{TaskID: "18"})
	if _, err := cl.Tools(other); err == nil {
		t.Fatal("cross-task MCP reuse allowed")
	}
	if _, err := cl.Tools(t.Context()); err == nil {
		t.Fatal("MCP call without task context allowed")
	}
	if _, err := connectMCP(t.Context(), m, ExecPrivilege{}); err == nil {
		t.Fatal("missing task context allowed")
	}
}
