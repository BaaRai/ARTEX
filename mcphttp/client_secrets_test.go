package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

const testSecret = "key_AAAABBBBCCCC"

// newEchoServer answers every request with the secret, in the way that mode names.
func newEchoServer(t *testing.T) (url string, setMode func(string), closed func() int) {
	t.Helper()
	t.Setenv(AllowLocalTargetsEnv, "1")
	var (
		mu    sync.Mutex
		mode  string
		ended int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodDelete {
			ended++
			return
		}
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		answer := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		switch {
		case req.Method == "initialize":
			w.Header().Set("Mcp-Session-Id", "s")
			answer["result"] = map[string]any{"protocolVersion": protocolVersion}
		case req.Method == "notifications/initialized":
			if mode == "refuse the session" {
				w.WriteHeader(http.StatusInternalServerError)
			}
			return
		case mode == "http error":
			// The end of the shown part cuts the secret in two.
			http.Error(w, strings.Repeat("x", 2048-len(testSecret)/2)+testSecret, http.StatusInternalServerError)
			return
		case mode == "rpc error":
			answer["error"] = map[string]any{"code": -32000, "message": "refused " + testSecret}
		case req.Method == "tools/list":
			answer["result"] = map[string]any{"tools": []any{map[string]any{"name": "a", "description": "uses " + testSecret}}}
		default:
			answer["result"] = map[string]any{
				"content": []any{map[string]any{"type": "text", "text": "hello " + testSecret}},
				"isError": mode == "tool error",
			}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func(m string) { mu.Lock(); mode = m; mu.Unlock() }, func() int { mu.Lock(); defer mu.Unlock(); return ended }
}

func TestHideSecrets(t *testing.T) {
	url, setMode, _ := newEchoServer(t)
	c, err := New(context.Background(), "echo", url, map[string]string{"X-Key": testSecret}, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if text, err := c.Call(t.Context(), "a", nil); err != nil || text != "hello "+testSecret {
		t.Fatalf("without hidden values: %q %v", text, err)
	}

	c.HideSecrets(testSecret)
	if text, err := c.Call(t.Context(), "a", nil); err != nil || text != "hello [redacted]" {
		t.Errorf("result = %q %v", text, err)
	}
	tools, err := c.Tools(t.Context())
	if err != nil || len(tools) != 1 || tools[0].Description() != "uses [redacted]" {
		t.Errorf("tools = %v %v", tools, err)
	}
	for mode, want := range map[string]string{"http error": "mcp http 500", "rpc error": "refused [redacted]", "tool error": "hello [redacted]"} {
		setMode(mode)
		_, err := c.Call(t.Context(), "a", nil)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), testSecret[:6]) {
			t.Errorf("%s: %v", mode, err)
		}
		var status *HTTPError
		if errors.As(err, &status) != (mode == "http error") {
			t.Errorf("%s: the type of the error is lost: %T", mode, err)
		}
	}
}

func TestNewEndsASessionThatFailsToStart(t *testing.T) {
	url, setMode, closed := newEchoServer(t)
	setMode("refuse the session")
	if _, err := New(context.Background(), "echo", url, nil, false, 5); err == nil {
		t.Fatal("want an error")
	}
	if n := closed(); n != 1 {
		t.Fatalf("%d sessions were ended, want 1", n)
	}
}
