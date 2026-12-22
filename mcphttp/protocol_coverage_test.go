package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// initializeResult is the minimal spec-shaped initialize answer used below.
func initializeResult(id int, version, instructions string) string {
	extra := ""
	if instructions != "" {
		extra = fmt.Sprintf(`,"instructions":%q`, instructions)
	}
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":%q,"capabilities":{},"serverInfo":{"name":"t","version":"0"}%s}}`, id, version, extra)
}

// The server's initialize instructions are exposed and non-text content blocks
// are flattened to explicit placeholders instead of being silently dropped.
func TestStreamableClientInstructionsAndNonTextContent(t *testing.T) {
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprint(w, initializeResult(req.ID, "2025-03-26", "Use read_file for source."))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"mixed","description":"mixed","inputSchema":{"type":"object"}}]}}`, req.ID)
		case "tools/call":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text","text":"head"},{"type":"image","mimeType":"image/png","data":"AAAA"},{"type":"resource","resource":{"uri":"file:///x","mimeType":"text/plain","text":"embedded"}}]}}`, req.ID)
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if got := c.Instructions(); got != "Use read_file for source." {
		t.Fatalf("instructions = %q", got)
	}
	if _, err := c.Tools(ctx); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	out, err := c.Call(ctx, "mixed", nil)
	if err != nil {
		t.Fatalf("tools/call: %v", err)
	}
	want := "head\n[image content (image/png) omitted: 4 base64 chars]\n\n[resource file:///x]\nembedded\n"
	if out != want {
		t.Fatalf("content = %q, want %q", out, want)
	}
}

// A ping embedded in a response stream is answered, and a tools/list_changed
// notification marks the cached list dirty until the next listing.
func TestStreamableClientAnswersPingAndTracksListChanged(t *testing.T) {
	var pingReplies, listCalls int32
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "" && req.ID == 99 {
			atomic.AddInt32(&pingReplies, 1)
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprint(w, initializeResult(req.ID, "2025-06-18", ""))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "text/event-stream")
			if atomic.AddInt32(&listCalls, 1) == 1 {
				fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\n\n")
				fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
			}
			fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[]}}\n\n", req.ID)
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if _, err := c.Tools(ctx); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	// The reply POST runs asynchronously so it cannot stall the reader.
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&pingReplies) != 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if got := atomic.LoadInt32(&pingReplies); got != 1 {
		t.Fatalf("ping replies = %d, want 1", got)
	}
	if !c.ToolsChanged() {
		t.Fatal("tools/list_changed was not recorded")
	}
	if _, err := c.Tools(ctx); err != nil {
		t.Fatalf("second tools/list: %v", err)
	}
	if c.ToolsChanged() {
		t.Fatal("a fresh listing must clear the list_changed flag")
	}
}

// A server RequestId is a string or a number, zero included; only a missing or
// null id has nothing to answer.
func TestServerRequestID(t *testing.T) {
	cases := []struct {
		raw  string
		want string
		ok   bool
	}{
		{`"ping-1"`, `"ping-1"`, true},
		{`0`, `0`, true},
		{`99`, `99`, true},
		// Beyond float64's exact integer range: the reply must echo it exactly.
		{`12345678901234567890`, `12345678901234567890`, true},
		{``, "", false},
		{`null`, "", false},
		{`true`, "", false},
	}
	for _, c := range cases {
		got, ok := serverRequestID(json.RawMessage(c.raw))
		if ok != c.ok || string(got) != c.want {
			t.Errorf("serverRequestID(%s) = %s, %v; want %s, %v", c.raw, got, ok, c.want, c.ok)
		}
	}
}

// A cancelled request sends notifications/cancelled with its request id.
func TestStreamableClientSendsCancellation(t *testing.T) {
	callID := make(chan int, 1)
	cancelled := make(chan int, 1)
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int            `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "notifications/cancelled" {
			if id, ok := req.Params["requestId"].(float64); ok {
				cancelled <- int(id)
			}
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprint(w, initializeResult(req.ID, "2025-06-18", ""))
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"slow","description":"slow","inputSchema":{"type":"object"}}]}}`, req.ID)
		case "tools/call":
			callID <- req.ID
			<-r.Context().Done() // never answers: the client gives up
		default:
			http.NotFound(w, r)
		}
	}))
	ctx := context.Background()
	c, err := New(ctx, "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer c.Close()
	if _, err := c.Tools(ctx); err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	callDone := make(chan error, 1)
	go func() {
		_, err := c.Call(callCtx, "slow", nil)
		callDone <- err
	}()
	// Cancel only once the server is actually handling the call: the entry
	// signal is the event, not a timer racing the handler.
	var wantID int
	select {
	case wantID = <-callID:
	case <-time.After(3 * time.Second):
		t.Fatal("tools/call never reached the server")
	}
	cancel()
	select {
	case err := <-callDone:
		if err == nil {
			t.Fatal("expected the call to be cancelled")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("cancelled call did not return")
	}
	select {
	case got := <-cancelled:
		if got != wantID {
			t.Fatalf("cancelled request id = %d, want %d", got, wantID)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no notifications/cancelled was sent")
	}
}
