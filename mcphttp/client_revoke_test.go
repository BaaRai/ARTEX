package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRevokeStopsLegacySSEReconnect(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")

	var sseConns, postCount atomic.Int32
	var closeOnce sync.Once
	dropFirst := make(chan struct{})
	initDone := make(chan struct{})

	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			n := sseConns.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			flusher, ok := w.(http.Flusher)
			if !ok {
				http.Error(w, "no flusher", http.StatusInternalServerError)
				return
			}
			_, _ = fmt.Fprintf(w, "event: endpoint\ndata: /message-%d\n\n", n)
			flusher.Flush()
			if n == 1 {
				select {
				case <-initDone:
				case <-r.Context().Done():
					return
				}
				_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"%s\",\"capabilities\":{},\"serverInfo\":{\"name\":\"t\"}}}\n\n", legacySSEProtocolVersion)
				flusher.Flush()
				select {
				case <-dropFirst:
				case <-r.Context().Done():
				}
				return
			}
			<-r.Context().Done()
		case "/message-1":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.Method == "initialize" {
				close(initDone)
			} else {
				postCount.Add(1)
			}
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer sseSrv.Close()
	defer closeOnce.Do(func() { close(dropFirst) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := NewSSE(ctx, "test", sseSrv.URL+"/sse", map[string]string{"Authorization": "Bearer secret"}, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}
	// Reset post count after notifications/initialized.
	postCount.Store(0)

	if err := cl.Revoke(); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	closeOnce.Do(func() { close(dropFirst) })

	if _, err := cl.call(ctx, "tools/list", nil); err == nil {
		t.Fatal("expected call after Revoke to fail")
	}
	if got := postCount.Load(); got != 0 {
		t.Fatalf("POSTs sent after Revoke = %d, want 0", got)
	}
	// Wait past the initial 1s reconnect backoff to confirm no second GET /sse.
	time.Sleep(1300 * time.Millisecond)
	if got := sseConns.Load(); got != 1 {
		t.Fatalf("SSE connection count = %d, want 1 (no reconnect after Revoke)", got)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("idempotent Close after Revoke: %v", err)
	}
}

func TestRevokeStopsStreamableHTTPWithoutDelete(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")

	var deletes, postsAfterInit atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.Method == "initialize" {
			w.Header().Set("Mcp-Session-Id", "sess-123")
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"%s","capabilities":{},"serverInfo":{"name":"t"}}}`, req.ID, protocolVersion)
			return
		}
		if req.Method == "notifications/initialized" {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		postsAfterInit.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := New(ctx, "test", srv.URL+"/mcp", map[string]string{"Authorization": "Bearer secret"}, false, 5)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := cl.Revoke(); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if got := deletes.Load(); got != 0 {
		t.Fatalf("Revoke sent %d DELETE request(s), want 0", got)
	}
	if _, err := cl.call(ctx, "tools/list", nil); err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("call after Revoke err = %v, want closed error", err)
	}
	if got := postsAfterInit.Load(); got != 0 {
		t.Fatalf("POSTs after Revoke = %d, want 0", got)
	}
	if err := cl.Close(); err != nil {
		t.Fatalf("Close after Revoke: %v", err)
	}
	if got := deletes.Load(); got != 0 {
		t.Fatalf("Close after Revoke sent %d DELETE request(s), want 0", got)
	}
}

func TestRevokeCancelsInFlightStreamableHTTP(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "1")

	callStarted := make(chan struct{})
	release := make(chan struct{})
	var cancelNotifs atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return
		}
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"%s","capabilities":{},"serverInfo":{"name":"t"}}}`, req.ID, protocolVersion)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "notifications/cancelled":
			cancelNotifs.Add(1)
			w.WriteHeader(http.StatusAccepted)
		case "tools/call":
			close(callStarted)
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cl, err := New(ctx, "test", srv.URL+"/mcp", map[string]string{"Authorization": "Bearer secret"}, false, 10)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, cerr := cl.call(ctx, "tools/call", map[string]any{"name": "slow"})
		errCh <- cerr
	}()
	select {
	case <-callStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("in-flight tools/call did not start")
	}

	if err := cl.Revoke(); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	select {
	case cerr := <-errCh:
		if cerr == nil {
			t.Fatal("expected in-flight call to fail on Revoke")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("in-flight call did not abort after Revoke")
	}
	time.Sleep(100 * time.Millisecond)
	if got := cancelNotifs.Load(); got != 0 {
		t.Fatalf("notifications/cancelled sent on Revoke = %d, want 0", got)
	}
}
