package mcphttp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func TestLegacySSEClientDiscoverAndCall(t *testing.T) {
	var mu sync.Mutex
	var stream http.ResponseWriter
	var flusher http.Flusher
	sessions := make(map[string]bool)
	messages := make(chan []byte, 8)

	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			id := "test-session"
			mu.Lock()
			sessions[id] = true
			stream, flusher = w, w.(http.Flusher)
			mu.Unlock()
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", "http://"+r.Host, id)
			flusher.Flush()
			for {
				select {
				case payload := <-messages:
					fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
					flusher.Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			mu.Lock()
			knownSession := sessions["test-session"]
			mu.Unlock()
			if r.URL.Query().Get("sessionId") != "test-session" || !knownSession {
				http.Error(w, "unknown session", http.StatusBadRequest)
				return
			}
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			var result any
			switch req.Method {
			case "initialize":
				result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "test", "version": "1"}}
			case "tools/list":
				result = map[string]any{"tools": []any{map[string]any{"name": "echo", "description": "echo input", "inputSchema": map[string]any{"type": "object"}}}}
			case "tools/call":
				result = map[string]any{"content": []any{map[string]any{"type": "text", "text": "ok"}}}
			default:
				result = map[string]any{}
			}
			resultJSON, err := json.Marshal(result)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			payload, _ := json.Marshal(rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: json.RawMessage(resultJSON)})
			mu.Lock()
			streamReady := stream != nil
			mu.Unlock()
			if streamReady {
				messages <- payload
			}
		default:
			http.NotFound(w, r)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", map[string]string{"Authorization ": "Bearer test"}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools) != 1 || !strings.Contains(tools[0].Name(), "echo") {
		t.Fatalf("unexpected tools: %#v", tools)
	}
	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "ok" {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}

func TestReadLimitedLine(t *testing.T) {
	short := bufio.NewReaderSize(strings.NewReader("hello\nnext\n"), 4)
	got, err := readLimitedLine(short, 16)
	if err != nil || got != "hello\n" {
		t.Fatalf("short = %q, %v", got, err)
	}
	got, err = readLimitedLine(short, 16)
	if err != nil || got != "next\n" {
		t.Fatalf("second = %q, %v", got, err)
	}

	exact := strings.Repeat("a", 7) + "\n"
	got, err = readLimitedLine(bufio.NewReaderSize(strings.NewReader(exact), 3), 8)
	if err != nil || got != exact {
		t.Fatalf("exact = %q, %v", got, err)
	}

	over := strings.Repeat("b", 8) + "\n"
	if _, err = readLimitedLine(bufio.NewReaderSize(strings.NewReader(over), 3), 8); err == nil || !strings.Contains(err.Error(), "exceeds 8 bytes") {
		t.Fatalf("over: %v", err)
	}

	got, err = readLimitedLine(bufio.NewReader(strings.NewReader("tail")), 16)
	if got != "tail" || !errors.Is(err, io.EOF) {
		t.Fatalf("eof = %q, %v", got, err)
	}
}

func TestReadLimitedSSELineCRAndCRLF(t *testing.T) {
	t.Run("bare CR lines", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("first\rsecond\r\r"))
		var skipLF bool
		for _, want := range []string{"first\r", "second\r", "\r"} {
			got, err := readLimitedSSELine(r, 16, &skipLF)
			if err != nil || got != want {
				t.Fatalf("got %q, %v; want %q, nil", got, err, want)
			}
		}
		got, err := readLimitedSSELine(r, 16, &skipLF)
		if got != "" || !errors.Is(err, io.EOF) {
			t.Fatalf("after bare CR = %q, %v; want \"\", io.EOF", got, err)
		}
	})

	t.Run("CRLF consumes optional LF without artificial blank line", func(t *testing.T) {
		r := bufio.NewReader(strings.NewReader("first\r\nsecond\r\n\r\nthird\r\n\nfourth\r\r\nfifth\n"))
		var skipLF bool
		for _, want := range []string{"first\r", "second\r", "\r", "third\r", "\n", "fourth\r", "\r", "fifth\n"} {
			got, err := readLimitedSSELine(r, 16, &skipLF)
			if err != nil || got != want {
				t.Fatalf("got %q, %v; want %q, nil", got, err, want)
			}
		}
		got, err := readLimitedSSELine(r, 16, &skipLF)
		if got != "" || !errors.Is(err, io.EOF) {
			t.Fatalf("after CRLF = %q, %v; want \"\", io.EOF", got, err)
		}
	})

	t.Run("does not block after CR waiting for optional LF", func(t *testing.T) {
		pr, pw := io.Pipe()
		defer pr.Close()
		defer pw.Close()

		done := make(chan struct {
			line string
			err  error
		}, 1)
		go func() {
			var skipLF bool
			line, err := readLimitedSSELine(bufio.NewReader(pr), 16, &skipLF)
			done <- struct {
				line string
				err  error
			}{line, err}
		}()

		if _, err := io.WriteString(pw, "hello\r"); err != nil {
			t.Fatalf("write: %v", err)
		}
		select {
		case res := <-done:
			if res.err != nil || res.line != "hello\r" {
				t.Fatalf("got %q, %v; want %q, nil", res.line, res.err, "hello\r")
			}
		case <-time.After(1 * time.Second):
			_ = pw.Close()
			<-done
			t.Fatal("readLimitedSSELine blocked after CR waiting for a future byte")
		}
	})

	t.Run("enforces line limit on bare CR", func(t *testing.T) {
		var skipLF bool
		exact := strings.Repeat("a", 7) + "\r"
		r := bufio.NewReader(strings.NewReader(exact + "\nnext\r\n"))
		got, err := readLimitedSSELine(r, 8, &skipLF)
		if err != nil || got != exact {
			t.Fatalf("exact CR = %q, %v", got, err)
		}
		got, err = readLimitedSSELine(r, 8, &skipLF)
		if err != nil || got != "next\r" {
			t.Fatalf("after exact CRLF = %q, %v; want %q, nil", got, err, "next\r")
		}
		skipLF = false
		over := strings.Repeat("b", 8) + "\r"
		if _, err = readLimitedSSELine(bufio.NewReader(strings.NewReader(over)), 8, &skipLF); err == nil || !strings.Contains(err.Error(), "exceeds 8 bytes") {
			t.Fatalf("over CR: %v", err)
		}
	})
}

func TestReadLimitedSSELineBufferBoundary(t *testing.T) {
	// The CR fills the last buffer exactly. The optional LF starts the next.
	exact := strings.Repeat("a", mcpMaxRPCBytes-1) + "\r"
	r := bufio.NewReaderSize(strings.NewReader(exact+"\nnext\n"), 4096)
	var skipLF bool
	line, err := readLimitedSSELine(r, mcpMaxRPCBytes, &skipLF)
	if err != nil || line != exact {
		t.Fatalf("exact line: got %d bytes, %v", len(line), err)
	}
	line, err = readLimitedSSELine(r, 5, &skipLF)
	if err != nil || line != "next\n" {
		t.Fatalf("after split CRLF: got %q, %v", line, err)
	}

	r.Reset(strings.NewReader(strings.Repeat("b", mcpMaxRPCBytes) + "\nnext\n"))
	line, err = readLimitedSSELine(r, mcpMaxRPCBytes, &skipLF)
	if err == nil || !strings.Contains(err.Error(), "exceeds") || line != "" {
		t.Fatalf("over limit: got %d bytes, %v", len(line), err)
	}
	line, err = readLimitedSSELine(r, 5, &skipLF)
	if err != nil || line != "next\n" {
		t.Fatalf("after oversized line: got %q, %v", line, err)
	}
}

func TestReadLimitedSSELineInterrupted(t *testing.T) {
	const tail = "data: incomplete response"
	r := bufio.NewReaderSize(io.MultiReader(strings.NewReader(tail), iotest.ErrReader(io.ErrUnexpectedEOF)), 16)
	line, err := readLimitedLine(r, len(tail))
	if line != tail || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted line: got %q, %v", line, err)
	}
}

func TestReadSSEEndpointRejectsLongLine(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	line := "data: " + strings.Repeat("a", mcpMaxRPCBytes) + "\n"
	if _, err = readSSEEndpoint(bufio.NewReader(strings.NewReader(line)), base); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("long line: %v", err)
	}
}

func TestReadSSEEndpointSameOrigin(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com:8443/sse")
	if err != nil {
		t.Fatal(err)
	}
	read := func(line string) (string, error) {
		stream := "event: endpoint\ndata: " + line + "\n\n"
		return readSSEEndpoint(bufio.NewReader(strings.NewReader(stream)), base)
	}
	for _, line := range []string{
		"/message?sessionId=1",
		"https://mcp.example.com:8443/message",
		"HTTPS://MCP.EXAMPLE.COM:8443/message",
		"//mcp.example.com:8443/message",
	} {
		got, err := read(line)
		if err != nil {
			t.Errorf("%q: %v", line, err)
			continue
		}
		u, err := url.Parse(got)
		if err != nil || !sameOrigin(base, u) {
			t.Errorf("%q: resolved to %q, not the configured origin", line, got)
		}
	}
	for _, line := range []string{
		"https://evil.example/message",
		"http://mcp.example.com:8443/message",
		"https://mcp.example.com:444/message",
		"//evil.example/message",
		"http://user:pass@mcp.example.com:8443/message",
		"ftp://mcp.example.com/message",
	} {
		if got, err := read(line); err == nil {
			t.Errorf("%q: accepted as %q, want a refusal", line, got)
		}
	}
}

func TestReadSSEEndpointDefaultPort(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	stream := "data: https://mcp.example.com:443/message\n\n"
	if _, err := readSSEEndpoint(bufio.NewReader(strings.NewReader(stream)), base); err != nil {
		t.Fatalf("explicit default port refused: %v", err)
	}
}

func TestParseMCPURL(t *testing.T) {
	for _, raw := range []string{"ftp://x/y", "not-a-url", "http:///nohost", ""} {
		if _, err := parseMCPURL(raw); err == nil {
			t.Errorf("%q accepted, want a refusal", raw)
		}
	}
	for _, raw := range []string{"http://x/y", "https://x:8443/y"} {
		if _, err := parseMCPURL(raw); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
}

func TestLegacySSERefusesCrossOriginEndpoint(t *testing.T) {
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: endpoint\ndata: http://evil.invalid/message\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false); err == nil {
		t.Fatal("cross-origin SSE endpoint accepted")
	}
}

func TestMCPClientRefusesCrossOriginRedirect(t *testing.T) {
	var hits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusFound)
	}))
	defer src.Close()

	base, err := url.Parse(src.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base)}
	resp, err := hc.Get(src.URL + "/sse")
	if err == nil {
		resp.Body.Close()
		t.Fatal("cross-origin redirect accepted")
	}
	if hits != 0 {
		t.Fatalf("redirect target was reached %d times", hits)
	}
}

func TestMCPClientAllowsSameOriginRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/sse2", http.StatusFound)
	})
	mux.HandleFunc("/sse2", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	base, err := url.Parse(srv.URL + "/sse")
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{CheckRedirect: redirectPolicy(base)}
	resp, err := hc.Get(srv.URL + "/sse")
	if err != nil {
		t.Fatalf("same-origin redirect refused: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
}

func TestLegacySSECloseUnblocksPendingCall(t *testing.T) {
	messages := make(chan []byte, 4)
	callPosted := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: endpoint\ndata: /msg\n\n")
		w.(http.Flusher).Flush()
		for {
			select {
			case payload := <-messages:
				fmt.Fprintf(w, "event: message\ndata: %s\n\n", payload)
				w.(http.Flusher).Flush()
			case <-r.Context().Done():
				return
			}
		}
	})
	mux.HandleFunc("/msg", func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.WriteHeader(http.StatusAccepted)
		if req.Method == "initialize" {
			raw, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": "2024-11-05"}})
			messages <- raw
			return
		}
		if req.Method == "tools/call" {
			select {
			case <-callPosted:
			default:
				close(callPosted)
			}
		}
	})
	srv := newLocalMCPServer(t, mux)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}

	defer c.Close()
	callDone := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, "t", nil)
		callDone <- err
	}()

	select {
	case <-callPosted:
	case err := <-callDone:
		t.Fatalf("Call returned before server received tools/call: %v", err)
	case <-ctx.Done():
		t.Fatalf("waiting for tools/call: %v", ctx.Err())
	}
	_ = c.Close()

	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("expected error when SSE client is closed mid-call")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("pending Call hung after Close()")
	}

	// Subsequent call on closed stream must also fail immediately, not hang.
	afterDone := make(chan error, 1)
	go func() {
		_, err := c.Call(ctx, "t", nil)
		afterDone <- err
	}()
	select {
	case err := <-afterDone:
		if err == nil {
			t.Fatal("expected error calling closed SSE client")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("subsequent Call on closed SSE client hung")
	}
}

func TestNewSSERespectsHandshakeContext(t *testing.T) {
	release := make(chan struct{})
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		_, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("NewSSE ignored handshake context deadline")
	}
}

func TestLegacySSEMultilineDataEvent(t *testing.T) {
	messages := make(chan string, 8)
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\r\ndata: /message\r\n\r\n")
			w.(http.Flusher).Flush()
			for {
				select {
				case frame := <-messages:
					fmt.Fprint(w, frame)
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusAccepted)
			if req.ID == 0 {
				return
			}
			switch req.Method {
			case "initialize":
				// Pretty-printed JSON across multiple data: lines with CRLF endings
				// and an SSE comment line inside the event.
				messages <- fmt.Sprintf(
					"event: message\r\n"+
						"data: {\r\n"+
						": keepalive\r\n"+
						"data:   \"jsonrpc\": \"2.0\",\r\n"+
						"data:   \"id\": %d,\r\n"+
						"data:   \"result\": {\r\n"+
						"data:     \"protocolVersion\": \"2024-11-05\",\r\n"+
						"data:     \"capabilities\": {}\r\n"+
						"data:   }\r\n"+
						"data: }\r\n"+
						"\r\n",
					req.ID,
				)
			case "tools/call":
				// Preceded by a multi-line server notification (ID == 0) to confirm
				// event buffers are flushed and reset on blank-line boundaries.
				messages <- "event: message\n" +
					"data: {\n" +
					"data: \"jsonrpc\": \"2.0\",\n" +
					"data: \"method\": \"notifications/progress\"\n" +
					"data: }\n\n" +
					fmt.Sprintf(
						"data:{\"jsonrpc\":\"2.0\",\n"+
							"data: \"id\":%d,\n"+
							"data: \"result\":{\"content\":[{\"type\":\"text\",\"text\":\"multiline-ok\"}]}}\n\n",
						req.ID,
					)
			}
		default:
			http.NotFound(w, r)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE with multiline initialize event failed: %v", err)
	}
	defer c.Close()

	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "multiline-ok" {
		t.Fatalf("Call() = %q, %v; want multiline-ok, nil", got, err)
	}
}

func BenchmarkReadLegacySSE4KiB(b *testing.B) {
	const prefix = `{"jsonrpc":"2.0","id":1,"result":"`
	const suffix = `"}`
	payload := prefix + strings.Repeat("x", 4096-len(prefix)-len(suffix)) + suffix
	stream := "event: message\ndata: " + payload + "\n\n"
	b.ReportAllocs()
	for b.Loop() {
		ch := make(chan *rpcResponse, 1)
		c := &Client{
			streamDone: make(chan struct{}),
			streamErr:  make(chan error, 1),
			pending:    map[int]chan *rpcResponse{1: ch},
		}
		c.readLegacySSE(bufio.NewReader(strings.NewReader(stream)))
		if len(ch) != 1 {
			b.Fatal("response not dispatched")
		}
	}
}

func TestReadLegacySSEFlushesMultilineAtEOF(t *testing.T) {
	ch := make(chan *rpcResponse, 1)
	c := &Client{
		streamDone: make(chan struct{}),
		streamErr:  make(chan error, 1),
		pending:    map[int]chan *rpcResponse{7: ch},
	}
	stream := "event: message\n" +
		"data: {\"jsonrpc\":\"2.0\",\n" +
		"data: \"id\":7,\n" +
		"data: \"result\":{\"ok\":true}}"
	c.readLegacySSE(bufio.NewReader(strings.NewReader(stream)))

	select {
	case resp := <-ch:
		if resp == nil || resp.ID != 7 {
			t.Fatalf("unexpected response: %+v", resp)
		}
	default:
		t.Fatal("multiline event terminated by EOF was not dispatched")
	}
}

type trackingCloser struct {
	closed bool
}

func (t *trackingCloser) Read([]byte) (int, error) { return 0, io.EOF }
func (t *trackingCloser) Close() error {
	t.closed = true
	return nil
}

func TestReadLegacySSECapsMultilinePayload(t *testing.T) {
	streamCtx, streamCancel := context.WithCancel(context.Background())
	body := &trackingCloser{}
	c := &Client{
		streamBody:   body,
		streamCtx:    streamCtx,
		streamCancel: streamCancel,
		streamDone:   make(chan struct{}),
		streamErr:    make(chan error, 1),
		pending:      make(map[int]chan *rpcResponse),
	}
	chunk := strings.Repeat("a", 64*1024)
	var b strings.Builder
	for b.Len() <= mcpMaxRPCBytes {
		b.WriteString("data: ")
		b.WriteString(chunk)
		b.WriteByte('\n')
	}
	b.WriteByte('\n')

	c.readLegacySSE(bufio.NewReader(strings.NewReader(b.String())))

	select {
	case err := <-c.streamErr:
		if err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("streamErr = %v, want payload size limit error", err)
		}
	default:
		t.Fatal("oversize multiline SSE event did not report an error")
	}
	if !body.closed {
		t.Fatal("oversize multiline SSE event left streamBody open")
	}
	if !errors.Is(streamCtx.Err(), context.Canceled) {
		t.Fatalf("streamCtx.Err() = %v, want context.Canceled", streamCtx.Err())
	}
}

func TestLegacySSEPreservesBufferedResponseWhenEOFPrecedesPostHeaders(t *testing.T) {
	messages := make(chan string)
	flushed := make(chan struct{}, 4)
	closeSSE := make(chan struct{})
	sseDone := make(chan struct{})
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			defer close(sseDone)
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
			w.(http.Flusher).Flush()
			for {
				select {
				case frame := <-messages:
					fmt.Fprint(w, frame)
					w.(http.Flusher).Flush()
					flushed <- struct{}{}
				case <-closeSSE:
					return
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			switch req.Method {
			case "initialize":
				w.WriteHeader(http.StatusAccepted)
				messages <- fmt.Sprintf(
					"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{}}}\n\n",
					req.ID,
				)
				<-flushed
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/call":
				// Send the SSE response and immediately close the SSE stream (EOF)
				// before writing POST HTTP headers.
				messages <- fmt.Sprintf(
					"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"buffered-ok\"}]}}\n\n",
					req.ID,
				)
				<-flushed
				close(closeSSE)
				<-sseDone
				// Hold POST headers until stream EOF cancels the POST request.
				<-r.Context().Done()
				return
			}
		default:
			http.NotFound(w, r)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}
	defer c.Close()

	got, err := c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err != nil || got != "buffered-ok" {
		t.Fatalf("Call() = %q, %v; want buffered-ok, nil", got, err)
	}
}

func TestLegacySSEReturnsStreamErrWhenPayloadLimitPrecedesPostHeaders(t *testing.T) {
	messages := make(chan string)
	flushed := make(chan struct{}, 4)
	sendOversize := make(chan struct{})
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/sse":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
			w.(http.Flusher).Flush()
			for {
				select {
				case frame := <-messages:
					fmt.Fprint(w, frame)
					w.(http.Flusher).Flush()
					flushed <- struct{}{}
				case <-sendOversize:
					chunk := strings.Repeat("a", 64*1024)
					for written := 0; written <= mcpMaxRPCBytes; written += len(chunk) {
						fmt.Fprintf(w, "data: %s\n", chunk)
					}
					fmt.Fprint(w, "\n")
					w.(http.Flusher).Flush()
					return
				case <-r.Context().Done():
					return
				}
			}
		case "/message":
			var req rpcRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			switch req.Method {
			case "initialize":
				w.WriteHeader(http.StatusAccepted)
				messages <- fmt.Sprintf(
					"event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{}}}\n\n",
					req.ID,
				)
				<-flushed
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/call":
				close(sendOversize)
				// Hold POST headers until the oversize SSE event cancels the POST request.
				<-r.Context().Done()
				return
			}
		default:
			http.NotFound(w, r)
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := NewSSE(ctx, "test", srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatalf("NewSSE: %v", err)
	}
	defer c.Close()

	_, err = c.Call(ctx, "echo", map[string]any{"value": "x"})
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("Call() err = %v; want payload size limit error", err)
	}
}

func TestReadLegacySSEBareCRMultilineWithoutEOF(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	ch1 := make(chan *rpcResponse, 1)
	ch2 := make(chan *rpcResponse, 1)
	c := &Client{
		streamDone: make(chan struct{}),
		streamErr:  make(chan error, 1),
		pending:    map[int]chan *rpcResponse{9: ch1, 10: ch2},
	}
	go c.readLegacySSE(bufio.NewReader(pr))

	bareCR := "event: message\r" +
		"data: {\"jsonrpc\":\"2.0\",\r" +
		"data: \"id\":9,\r" +
		"data: \"result\":{\"ok\":true}}\r\r"
	if _, err := io.WriteString(pw, bareCR); err != nil {
		t.Fatalf("write bare-CR event: %v", err)
	}

	select {
	case resp := <-ch1:
		if resp == nil || resp.ID != 9 {
			t.Fatalf("bare-CR response = %+v, want ID 9", resp)
		}
	case <-time.After(1 * time.Second):
		_ = pw.Close()
		<-c.streamDone
		t.Fatal("bare-CR multiline SSE event was not dispatched while stream remained open")
	}

	crlf := "event: message\r\n" +
		"data: {\"jsonrpc\":\"2.0\",\r\n" +
		"data: \"id\":10,\r\n" +
		"data: \"result\":{\"ok\":true}}\r\n\r\n"
	if _, err := io.WriteString(pw, crlf); err != nil {
		t.Fatalf("write CRLF event: %v", err)
	}

	select {
	case resp := <-ch2:
		if resp == nil || resp.ID != 10 {
			t.Fatalf("CRLF response = %+v, want ID 10", resp)
		}
	case <-time.After(1 * time.Second):
		_ = pw.Close()
		<-c.streamDone
		t.Fatal("CRLF multiline SSE event following bare-CR event was not dispatched")
	}

	_ = pw.Close()
	<-c.streamDone
}

func TestReadSSEEndpointBareCR(t *testing.T) {
	base, err := url.Parse("https://mcp.example.com/sse")
	if err != nil {
		t.Fatal(err)
	}
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	done := make(chan struct {
		endpoint string
		err      error
	}, 1)
	go func() {
		ep, readErr := readSSEEndpoint(bufio.NewReader(pr), base)
		done <- struct {
			endpoint string
			err      error
		}{ep, readErr}
	}()

	if _, err := io.WriteString(pw, "event: endpoint\rdata: /message?sessionId=cr\r\r"); err != nil {
		t.Fatalf("write endpoint: %v", err)
	}

	select {
	case res := <-done:
		if res.err != nil || res.endpoint != "https://mcp.example.com/message?sessionId=cr" {
			t.Fatalf("readSSEEndpoint = %q, %v", res.endpoint, res.err)
		}
	case <-time.After(1 * time.Second):
		_ = pw.Close()
		<-done
		t.Fatal("readSSEEndpoint blocked on bare-CR endpoint frame without EOF")
	}
}
