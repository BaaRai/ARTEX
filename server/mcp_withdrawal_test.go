package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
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

func TestMCPWithdrawalClosesActiveClients(t *testing.T) {
	t.Setenv(mcphttp.AllowLocalTargetsEnv, "1")
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.pg

	connectLiveSSE := func(t *testing.T) (*mcphttp.Client, *atomic.Int32, func()) {
		t.Helper()
		var conns atomic.Int32
		initDone := make(chan struct{})
		dropFirst := make(chan struct{})
		var dropOnce sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/sse":
				n := conns.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				flusher := w.(http.Flusher)
				_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /message-%d\n\n", n)
				flusher.Flush()
				if n == 1 {
					<-initDone
					_, _ = fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"serverInfo\":{\"name\":\"t\"}}}\n\n")
					flusher.Flush()
					select {
					case <-dropFirst:
					case <-r.Context().Done():
					}
					return
				}
				<-r.Context().Done()
			case "/message-1":
				var req struct {
					Method string `json:"method"`
				}
				if err := json.NewDecoder(r.Body).Decode(&req); err == nil && req.Method == "initialize" {
					close(initDone)
				}
				w.WriteHeader(http.StatusAccepted)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(func() {
			dropOnce.Do(func() { close(dropFirst) })
			srv.Close()
		})
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		cl, err := mcphttp.NewSSE(ctx, "t-sse", srv.URL+"/sse", map[string]string{"Authorization": "Bearer secret"}, false)
		if err != nil {
			t.Fatalf("NewSSE: %v", err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		return cl, &conns, func() { dropOnce.Do(func() { close(dropFirst) }) }
	}

	// 1) Disabling via POST /api/mcp immediately revokes the active client.
	cl1, conns1, drop1 := connectLiveSSE(t)
	id1, err := pg.SaveMCP(&db.MCPServer{Name: "t-active-disable", Transport: "sse", URL: "http://127.0.0.1:1/sse", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id1) })
	stored1, err := s.loadMCPServer(context.Background(), id1)
	if err != nil || stored1 == nil {
		t.Fatalf("loadMCPServer(%d): %v", id1, err)
	}
	unreg1, ok := s.activeMCP.Register(id1, stored1.UpdatedAt, s.activeMCP.SnapshotAllGen(), cl1)
	if !ok {
		t.Fatal("register cl1 failed")
	}
	defer unreg1()
	if resp := request("POST", "/api/mcp", fmt.Sprintf(`{"id":%d,"name":"t-active-disable","transport":"sse","url":"http://127.0.0.1:1/sse","enabled":false}`, id1)); resp.Code != 200 {
		t.Fatalf("disable POST /api/mcp: %d %s", resp.Code, resp.Body.String())
	}
	drop1()
	time.Sleep(1300 * time.Millisecond)
	if got := conns1.Load(); got != 1 {
		t.Fatalf("disabled MCP reconnected: conns=%d want 1", got)
	}

	// 2) Deleting via DELETE /api/mcp/{id} immediately revokes the active client.
	cl2, conns2, drop2 := connectLiveSSE(t)
	id2, err := pg.SaveMCP(&db.MCPServer{Name: "t-active-delete", Transport: "sse", URL: "http://127.0.0.1:1/sse", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id2) })
	stored2, err := s.loadMCPServer(context.Background(), id2)
	if err != nil || stored2 == nil {
		t.Fatalf("loadMCPServer(%d): %v", id2, err)
	}
	unreg2, ok := s.activeMCP.Register(id2, stored2.UpdatedAt, s.activeMCP.SnapshotAllGen(), cl2)
	if !ok {
		t.Fatal("register cl2 failed")
	}
	defer unreg2()
	if resp := request("DELETE", fmt.Sprintf("/api/mcp/%d", id2), ""); resp.Code != 200 {
		t.Fatalf("DELETE /api/mcp/%d: %d %s", id2, resp.Code, resp.Body.String())
	}
	drop2()
	time.Sleep(1300 * time.Millisecond)
	if got := conns2.Load(); got != 1 {
		t.Fatalf("deleted MCP reconnected: conns=%d want 1", got)
	}

	// 3) Changing credentials via toolUpdateMCP immediately revokes the old revision client.
	cl3, conns3, drop3 := connectLiveSSE(t)
	id3, err := pg.SaveMCP(&db.MCPServer{Name: "t-active-reconfig", Transport: "sse", URL: "http://127.0.0.1:1/sse", Env: json.RawMessage(`{"Authorization":"Bearer old"}`), Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id3) })
	stored3, err := s.loadMCPServer(context.Background(), id3)
	if err != nil || stored3 == nil {
		t.Fatalf("loadMCPServer(%d): %v", id3, err)
	}
	unreg3, ok := s.activeMCP.Register(id3, stored3.UpdatedAt, s.activeMCP.SnapshotAllGen(), cl3)
	if !ok {
		t.Fatal("register cl3 failed")
	}
	defer unreg3()
	res, err := s.toolUpdateMCP().Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"id":%d,"name":"t-active-reconfig","transport":"sse","url":"http://127.0.0.1:1/sse","env":{"Authorization":"Bearer new"},"enabled":true}`, id3)), nil)
	if err != nil || res.IsError {
		t.Fatalf("toolUpdateMCP: err=%v res=%s", err, res.Flatten())
	}
	drop3()
	time.Sleep(1300 * time.Millisecond)
	if got := conns3.Load(); got != 1 {
		t.Fatalf("reconfigured MCP reconnected: conns=%d want 1", got)
	}
}
