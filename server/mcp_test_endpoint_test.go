package server

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// The non-caching test endpoint must refuse a panel stdio MCP in required
// sandbox mode (the runner owns task stdio there) and 404 an unknown id.
func TestTestMCPEndpointGuards(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	id, err := pg.SaveMCP(&db.MCPServer{Name: "test-stdio-probe", Transport: "stdio", Command: "echo", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })

	old := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(old) })

	call := func(id string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/mcp/"+id+"/test", nil)
		req.SetPathValue("id", id)
		s.pgTestMCP(w, req)
		return w
	}
	if w := call(strconv.FormatInt(id, 10)); w.Code != http.StatusConflict {
		t.Fatalf("required-mode stdio test got %d, want 409: %s", w.Code, w.Body.String())
	}
	if w := call("999999999"); w.Code != http.StatusNotFound {
		t.Fatalf("unknown id got %d, want 404", w.Code)
	}
}
