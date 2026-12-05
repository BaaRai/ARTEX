package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func setLimits(t *testing.T, msg, line, endpoint int) {
	t.Helper()
	om, ol, oe := maxMessageBytes, maxLineBytes, maxEndpointBytes
	maxMessageBytes, maxLineBytes, maxEndpointBytes = msg, line, endpoint
	t.Cleanup(func() { maxMessageBytes, maxLineBytes, maxEndpointBytes = om, ol, oe })
}

func TestReadBoundedLineBoundary(t *testing.T) {
	for _, term := range []string{"\n", "\r\n"} {
		ok := strings.Repeat("a", 10)
		got, err := readBoundedLine(bufio.NewReader(strings.NewReader(ok+term)), 10)
		if err != nil || got != ok {
			t.Fatalf("exactly the limit (term %q): %q, %v", term, got, err)
		}
		if _, err := readBoundedLine(bufio.NewReader(strings.NewReader(ok+"b"+term)), 10); err != errLineTooLong {
			t.Fatalf("limit+1 (term %q): %v", term, err)
		}
	}
	// no terminator and larger than the reader buffer: refused without reading it all
	if _, err := readBoundedLine(bufio.NewReaderSize(strings.NewReader(strings.Repeat("x", 1<<20)), 16), 100); err != errLineTooLong {
		t.Fatalf("unterminated long line: %v", err)
	}
}

func TestReadSSEEventLimits(t *testing.T) {
	setLimits(t, 20, 30, 64)
	// multi-line data is joined with a newline; comments and other fields ignored
	got, err := readSSEEvent(bufio.NewReader(strings.NewReader(": c\nevent: message\ndata: ab\ndata: cd\n\n")), maxLineBytes)
	if err != nil || got != "ab\ncd" {
		t.Fatalf("got %q, %v", got, err)
	}
	// whole event exactly at the budget is accepted (10 + 1 + 9 = 20)
	ev := "data: " + strings.Repeat("a", 10) + "\ndata: " + strings.Repeat("b", 9) + "\n\n"
	if got, err := readSSEEvent(bufio.NewReader(strings.NewReader(ev)), maxLineBytes); err != nil || len(got) != 20 {
		t.Fatalf("at budget: %q, %v", got, err)
	}
	// one byte over, although every line is within the line limit
	ev = "data: " + strings.Repeat("a", 10) + "\ndata: " + strings.Repeat("b", 10) + "\n\n"
	if _, err := readSSEEvent(bufio.NewReader(strings.NewReader(ev)), maxLineBytes); err == nil || !strings.Contains(err.Error(), "event exceeds") {
		t.Fatalf("over budget: %v", err)
	}
	// a single line over the line limit
	if _, err := readSSEEvent(bufio.NewReader(strings.NewReader("data: "+strings.Repeat("a", 31)+"\n\n")), maxLineBytes); err != errLineTooLong {
		t.Fatalf("long line: %v", err)
	}
}

// streamableServer answers initialize normally and tools/list with body(id).
func streamableServer(t *testing.T, ctype string, body func(id int) string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
		case "tools/list":
			w.Header().Set("Content-Type", ctype)
			fmt.Fprint(w, body(req.ID))
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestStreamableJSONBodyBudget(t *testing.T) {
	const limit = 4096
	setLimits(t, limit, limit, 64)
	exact := func(id int) string { // valid JSON padded to exactly the budget
		b := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, id)
		return b + strings.Repeat(" ", limit-len(b))
	}
	over := func(id int) string { return exact(id) + " " }
	for name, tc := range map[string]struct {
		body    func(int) string
		wantErr bool
	}{"at budget": {exact, false}, "over budget": {over, true}} {
		srv := streamableServer(t, "application/json", tc.body)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := New(ctx, "t", srv.URL, nil, false, 5)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.Tools(ctx)
		cancel()
		if (err != nil) != tc.wantErr || (err != nil && !strings.Contains(err.Error(), "exceeds")) {
			t.Fatalf("%s: err = %v", name, err)
		}
	}
}

func TestStreamableSSEEventBudget(t *testing.T) {
	setLimits(t, 200, 200, 64)
	big := func(id int) string {
		return fmt.Sprintf("data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"pad\":\"%s\"}}\n\n", id, strings.Repeat("a", 300))
	}
	srv := streamableServer(t, "text/event-stream", big)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := New(ctx, "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Tools(ctx); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
}

// legacyServer is a legacy SSE server whose behaviour per method is injectable. reply returns
// the payload to push on the stream (or "" for none); stream receives the request context of
// the GET so tests can observe the socket being released.
type legacyServer struct {
	srv                 *httptest.Server
	messages            chan string
	released            chan struct{}
	posts               atomic.Int32
	getAccept, postType atomic.Value
}

func newLegacyServer(t *testing.T, endpoint bool, reply func(req rpcRequest, w http.ResponseWriter) string) *legacyServer {
	t.Helper()
	ls := &legacyServer{messages: make(chan string, 16), released: make(chan struct{})}
	ls.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			ls.getAccept.Store(r.Header.Get("Accept"))
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			if endpoint {
				fmt.Fprintf(w, "event: endpoint\ndata: %s/message\n\n", "http://"+r.Host)
			} else {
				fmt.Fprint(w, ": keepalive\n\n")
			}
			fl.Flush()
			for {
				select {
				case m, ok := <-ls.messages:
					if !ok {
						return // server closes the stream
					}
					fmt.Fprint(w, m)
					fl.Flush()
				case <-r.Context().Done():
					close(ls.released)
					return
				}
			}
		case "/message":
			ls.posts.Add(1)
			ls.postType.Store(r.Header.Get("Content-Type"))
			var req rpcRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			if p := reply(req, w); p != "" {
				ls.messages <- "event: message\ndata: " + p + "\n\n"
			}
		}
	}))
	t.Cleanup(ls.srv.Close)
	return ls
}

func initReply(req rpcRequest, _ http.ResponseWriter) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}}`, req.ID)
}

func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s was not released", what)
	}
}

func TestLegacySSESetupBounds(t *testing.T) {
	// no endpoint is ever announced: the connect context bounds setup and the socket is released
	ls := newLegacyServer(t, false, initReply)
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := NewSSE(ctx, "s", ls.srv.URL+"/sse", nil, false); err == nil {
		t.Fatal("expected a setup failure")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("setup not bounded by ctx: %v", d)
	}
	waitClosed(t, ls.released, "stream socket after endpoint timeout")

	// endpoint announced but the handshake never answered: the per-server timeout bounds it
	ls = newLegacyServer(t, true, func(rpcRequest, http.ResponseWriter) string { return "" })
	start = time.Now()
	if _, err := NewSSETimeout(context.Background(), "s", ls.srv.URL+"/sse", nil, false, 1); err == nil {
		t.Fatal("expected a handshake failure")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("handshake not bounded by timeout_seconds: %v", d)
	}
	waitClosed(t, ls.released, "stream socket after handshake timeout")
}

func TestLegacySSEEndpointLineBudget(t *testing.T) {
	setLimits(t, 1024, 1024, 32)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "data: /%s\n\n", strings.Repeat("a", 100))
	}))
	defer srv.Close()
	if _, err := NewSSE(context.Background(), "s", srv.URL+"/sse", nil, false); err == nil || !strings.Contains(err.Error(), "endpoint") {
		t.Fatalf("err = %v", err)
	}
}

func TestLegacySSEEstablishedStreamOutlivesConnectContext(t *testing.T) {
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method == "tools/list" {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"echo"}]}}`, req.ID)
		}
		return initReply(req, w)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	c, err := NewSSE(ctx, "s", ls.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cancel() // the connect context ends; the established stream must stay healthy
	time.Sleep(100 * time.Millisecond)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	tools, err := c.Tools(ctx2)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = %v, %v", tools, err)
	}
}

func TestLegacySSETerminalStreamErrorReleasesWaiters(t *testing.T) {
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method == "tools/list" {
			return "" // never answered; the server then drops the stream
		}
		return initReply(req, w)
	})
	c, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	errc := make(chan error, 1)
	go func() {
		_, err := c.Tools(context.Background())
		errc <- err
	}()
	for ls.posts.Load() < 3 { // initialize, initialized, tools/list
		time.Sleep(10 * time.Millisecond)
	}
	close(ls.messages) // server ends the stream
	select {
	case err := <-errc:
		if err == nil || !strings.Contains(err.Error(), "stream") {
			t.Fatalf("waiter err = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("waiting call was not released by the stream end")
	}
	waitClosed(t, c.streamDone, "reader goroutine")
	// later calls fail immediately instead of hanging
	start := time.Now()
	if _, err := c.Tools(context.Background()); err == nil || time.Since(start) > time.Second {
		t.Fatalf("call after stream end: %v after %v", err, time.Since(start))
	}
}

func TestLegacySSEOversizedEventEndsStream(t *testing.T) {
	setLimits(t, 200, 400, 64)
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method == "tools/list" {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"pad":"%s"}}`, req.ID, strings.Repeat("a", 300))
		}
		return initReply(req, w)
	})
	c, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := c.Tools(ctx); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v", err)
	}
	waitClosed(t, ls.released, "stream socket after oversized event")
}

func TestLegacySSECloseReleasesWaitingCall(t *testing.T) {
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method == "tools/list" {
			return ""
		}
		return initReply(req, w)
	})
	c, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() {
		_, err := c.Tools(context.Background())
		errc <- err
	}()
	for ls.posts.Load() < 3 {
		time.Sleep(10 * time.Millisecond)
	}
	_ = c.Close()
	_ = c.Close() // idempotent
	select {
	case err := <-errc:
		if err == nil {
			t.Fatal("expected an error")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not release the waiting call")
	}
	waitClosed(t, ls.released, "stream socket after Close")
}

func TestLegacySSERequestTimeout(t *testing.T) {
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method == "tools/list" {
			return ""
		}
		return initReply(req, w)
	})
	c, err := NewSSETimeout(context.Background(), "s", ls.srv.URL+"/sse", nil, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := time.Now()
	if _, err := c.Tools(context.Background()); err == nil {
		t.Fatal("expected a timeout")
	}
	if d := time.Since(start); d < 900*time.Millisecond || d > 3*time.Second {
		t.Fatalf("request timeout = %v, want ~1s", d)
	}
}
