package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

// A queued initial discovery must not connect (or send configured headers)
// after the operator disabled or deleted the row it was queued for. An explicit
// Refresh remains an operator action and may still probe a disabled row.
func TestMCPDiscoveryHonorsWithdrawal(t *testing.T) {
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg

	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "no mcp here", http.StatusNotFound)
	}))
	defer target.Close()

	save := func(name string) int64 {
		t.Helper()
		id, err := pg.SaveMCP(&db.MCPServer{Name: name, Transport: "http", URL: target.URL + "/mcp", Enabled: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pg.DeleteMCP(id) })
		return id
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Disabled before the queued discovery runs.
	id := save("t-withdraw-disabled")
	if _, err := pg.SaveMCP(&db.MCPServer{ID: id, Name: "t-withdraw-disabled", Transport: "http", URL: target.URL + "/mcp", Enabled: false}); err != nil {
		t.Fatal(err)
	}
	submitted := &db.MCPServer{ID: id, Name: "t-withdraw-disabled", Transport: "http", URL: target.URL + "/mcp", Enabled: true}
	if err := s.discoverAndCacheMCP(ctx, submitted); err == nil {
		t.Fatal("background discovery connected to a disabled MCP")
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("disabled MCP received %d request(s), want 0", got)
	}

	// Explicit Refresh on the disabled row still connects.
	if err := s.discoverAndCacheMCPExplicit(ctx, submitted); err == nil {
		t.Fatal("expected the 404 test endpoint to fail initialization")
	}
	if got := hits.Load(); got == 0 {
		t.Fatal("explicit refresh did not attempt to connect to the disabled row")
	}

	// Deleted before the queued discovery runs.
	hits.Store(0)
	id2 := save("t-withdraw-deleted")
	if err := pg.DeleteMCP(id2); err != nil {
		t.Fatal(err)
	}
	deleted := &db.MCPServer{ID: id2, Name: "t-withdraw-deleted", Transport: "http", URL: target.URL + "/mcp", Enabled: true}
	if err := s.discoverAndCacheMCP(ctx, deleted); err == nil {
		t.Fatal("background discovery connected for a deleted MCP")
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("deleted MCP received %d request(s), want 0", got)
	}
}
