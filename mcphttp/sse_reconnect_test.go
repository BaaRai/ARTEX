package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// sseTestStream is one live GET /sse connection the test can push frames into.
type sseStream chan string

// newSSETestServer serves a legacy SSE endpoint (/sse) and its message endpoint
// (/message-N, one per stream generation). It answers initialize on the newest
// live stream and records every POST path.
func newSSETestServer(t *testing.T) (url string, posted chan string, closeFirst func()) {
	t.Helper()
	var mu sync.Mutex
	var streams []sseStream
	posted = make(chan string, 32)
	gets := 0
	first := make(chan struct{})
	var once sync.Once
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			mu.Lock()
			gets++
			n := gets
			mu.Unlock()
			// Publish the stream before the endpoint: the client may POST
			// initialize as soon as it reads the flushed endpoint, and the POST
			// handler indexes the newest stream.
			out := make(sseStream, 16)
			mu.Lock()
			streams = append(streams, out)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: /message-%d\n\n", n)
			w.(http.Flusher).Flush()
			var stop <-chan struct{} // generation 1 is closed by the test; nil never selects
			if n == 1 {
				stop = first
			}
			for {
				select {
				case msg := <-out:
					fmt.Fprintf(w, "data: %s\n\n", msg)
					w.(http.Flusher).Flush()
				case <-stop:
					return // end generation 1 so the client reconnects
				case <-r.Context().Done():
					return
				}
			}
		}
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		posted <- r.URL.Path
		w.WriteHeader(http.StatusAccepted)
		if req.Method == "initialize" {
			mu.Lock()
			stream := streams[len(streams)-1]
			mu.Unlock()
			stream <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2024-11-05","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		}
		if req.Method == "tools/call" {
			mu.Lock()
			stream := streams[len(streams)-1]
			mu.Unlock()
			stream <- fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"ok"}]}}`, req.ID)
		}
	}))
	return srv.URL + "/sse", posted, func() { once.Do(func() { close(first) }) }
}

// Legacy calls are no longer serialized by one global lock: a second call can
// start while the first is still in flight.
func TestLegacyCallsRunConcurrently(t *testing.T) {
	firstStarted := make(chan struct{})
	secondStarted := make(chan struct{})
	initID := make(chan int, 1)
	var once1, once2 sync.Once
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
			w.(http.Flusher).Flush()
			select {
			case id := <-initID:
				fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{},\"serverInfo\":{\"name\":\"t\",\"version\":\"0\"}}}\n\n", id)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
			<-r.Context().Done()
			return
		}
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "one":
			once1.Do(func() { close(firstStarted) })
			select { // only reachable when call 2 is not blocked behind a global lock
			case <-secondStarted:
			case <-r.Context().Done():
			}
		case "two":
			once2.Do(func() { close(secondStarted) })
		}
		if req.Method == "initialize" {
			initID <- req.ID
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()

	done := make(chan error, 2)
	go func() {
		_, err := c.legacyRoundTrip(ctx, rpcRequest{ID: 1, Method: "one"}, false)
		done <- err
	}()
	go func() {
		select {
		case <-firstStarted:
		case <-ctx.Done():
			return
		}
		_, err := c.legacyRoundTrip(ctx, rpcRequest{ID: 2, Method: "two"}, false)
		done <- err
	}()
	select {
	case <-secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("second legacy call never reached the server: calls are serialized")
	}
	<-done
	<-done
}

// A dropped SSE stream reconnects with backoff, re-reads the endpoint event and
// serves calls on the new stream.
func TestLegacyStreamReconnects(t *testing.T) {
	url, posted, closeFirst := newSSETestServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", url, nil, false)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	for len(posted) > 0 { // initialize + initialized on generation 1
		<-posted
	}
	closeFirst()

	// First reconnect waits the 1s backoff.
	deadline := time.Now().Add(8 * time.Second)
	for {
		c.mu.Lock()
		current := c.messageURL
		c.mu.Unlock()
		if current == url[:len(url)-len("/sse")]+"/message-2" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stream did not reconnect, messageURL=%q", current)
		}
		time.Sleep(50 * time.Millisecond)
	}
	// The replacement session must initialize on the new endpoint before
	// ordinary calls are admitted.
	waitPath := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			select {
			case p := <-posted:
				if p == want {
					return
				}
			case <-time.After(200 * time.Millisecond):
			}
		}
		t.Fatalf("no POST to %s within deadline", want)
	}
	waitPath("/message-2") // initialize
	waitPath("/message-2") // notifications/initialized
	// A real tool call then works on the replacement session. The admission
	// gate opens as initialize returns, so retry briefly until it does.
	deadline = time.Now().Add(5 * time.Second)
	for {
		raw, err := c.call(ctx, "tools/call", map[string]any{"name": "x", "arguments": map[string]any{}})
		if err == nil {
			if !strings.Contains(string(raw), "ok") {
				t.Fatalf("tools/call after reconnect result = %s, want ok content", raw)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("tools/call after reconnect: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
