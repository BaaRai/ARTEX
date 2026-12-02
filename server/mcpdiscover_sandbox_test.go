package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/db"
	"github.com/mkilijanek/artex/sandbox"
)

func withSandboxRequired(t *testing.T) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

// The panel must never start a stdio MCP process in required mode. The canary
// command would create a file if connectStdioMCP reached it; the guard returns
// before the process is spawned.
func TestSandboxRefusesStdioMCPSpawn(t *testing.T) {
	withSandboxRequired(t)
	dir := t.TempDir()
	canary := filepath.Join(dir, "stdio-mcp-ran")
	args, _ := json.Marshal([]string{"-c", "touch " + canary})
	m := &db.MCPServer{Name: "t-sandbox-stdio", Transport: "stdio", Command: "sh", Args: args, Enabled: true}
	_, err := connectStdioMCP(context.Background(), m)
	if err == nil || !strings.Contains(err.Error(), "ARTEX_SANDBOX=required") {
		t.Fatalf("discovery error = %v, want the sandbox refusal", err)
	}
	if _, statErr := os.Stat(canary); statErr == nil {
		t.Fatal("stdio MCP command ran on the panel in required mode")
	}
}
