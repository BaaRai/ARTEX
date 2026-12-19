package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/mcphttp"
)

// A remote MCP that accepts the connection and never answers must be cut off by
// the caller's context: per-run assembly relies on that to bound a hung server.
func TestConnectMCPHonorsContextDeadline(t *testing.T) {
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	block := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(block); srv.Close() })

	m := &db.MCPServer{Name: "hang", Transport: "http", URL: srv.URL, Enabled: true}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := connectMCP(ctx, m, ExecPrivilege{}); err == nil {
		t.Fatal("connectMCP() = nil error, want a deadline error")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("connectMCP took %v, want it bounded by the context", elapsed)
	}
}
