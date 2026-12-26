package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type fixtureTool struct {
	actool.CoreTool
	call func(context.Context) (actool.Result, error)
}

func (fixtureTool) Name() string                { return "fixture" }
func (fixtureTool) Description() string         { return "test" }
func (fixtureTool) InputSchema() map[string]any { return map[string]any{"type": "object"} }
func (f fixtureTool) Call(ctx context.Context, _ json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	return f.call(ctx)
}

func TestBridgeRequestsAndSessionReset(t *testing.T) {
	for _, tc := range []struct {
		name   string
		call   func(context.Context) (actool.Result, error)
		probe  error
		reset  bool
		status int
	}{
		{"success", func(context.Context) (actool.Result, error) { return actool.Text("ok"), nil }, nil, false, 200},
		{"tool error keeps session", func(context.Context) (actool.Result, error) { return actool.Errorf("invalid input"), nil }, nil, false, 200},
		{"dead connection", func(context.Context) (actool.Result, error) { return actool.Errorf("disconnected"), nil }, errors.New("dead"), true, 200},
		{"call failure", func(context.Context) (actool.Result, error) {
			return actool.Result{}, errors.New("secret must not escape")
		}, nil, true, 200},
		{"deadline", func(ctx context.Context) (actool.Result, error) { <-ctx.Done(); return actool.Result{}, ctx.Err() }, nil, true, 200},
		{"oversized", func(context.Context) (actool.Result, error) {
			return actool.Text(strings.Repeat("x", sandbox.MCPMaxBytes+1)), nil
		}, nil, false, 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeout := 5000
			if tc.name == "deadline" {
				timeout = 20
			}
			h := bridgeHandler("server", nil, map[string]actool.CoreTool{"fixture": fixtureTool{call: tc.call}}, func(context.Context) error { return tc.probe })
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(fmt.Sprintf(`{"server":"server","method":"call","name":"fixture","input":{},"timeout_ms":%d}`, timeout))))
			if w.Code != tc.status {
				t.Fatalf("status %d", w.Code)
			}
			if w.Code == 200 {
				var out sandbox.MCPResponse
				if json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Reset != tc.reset {
					t.Fatalf("response %s", w.Body.String())
				}
			}
			if strings.Contains(w.Body.String(), "secret must not escape") {
				t.Fatal("leaked transport error")
			}
		})
	}
	h := bridgeHandler("server", []sandbox.MCPTool{{Name: "fixture"}}, nil, nil)
	for _, body := range []string{`invalid`, `{"server":"other","timeout_ms":20}`, `{"server":"server","timeout_ms":0}`} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(body)))
		if w.Code != 400 {
			t.Fatal("invalid request accepted")
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("POST", "/rpc", strings.NewReader(`{"server":"server","method":"list","timeout_ms":20}`)))
	if w.Code != 200 || !strings.Contains(w.Body.String(), "fixture") {
		t.Fatal("tool listing failed")
	}
}

func TestBridgeGateTimeoutKeepsSession(t *testing.T) {
	entered := make(chan struct{})
	markEntered := sync.OnceFunc(func() { close(entered) })
	release := make(chan struct{})
	tool := fixtureTool{call: func(ctx context.Context) (actool.Result, error) {
		markEntered()
		select {
		case <-release:
			return actool.Text("ok"), nil
		case <-ctx.Done():
			return actool.Result{}, ctx.Err()
		}
	}}
	h := bridgeHandler("server", nil, map[string]actool.CoreTool{"fixture": tool}, nil)
	request := func(timeout int) *http.Request {
		return httptest.NewRequest("POST", "/rpc", strings.NewReader(fmt.Sprintf(`{"server":"server","method":"call","name":"fixture","input":{},"timeout_ms":%d}`, timeout)))
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(first, request(30000).WithContext(ctx))
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first call did not enter the tool")
	}

	second := httptest.NewRecorder()
	h.ServeHTTP(second, request(20))
	var busy sandbox.MCPResponse
	if second.Code != 200 || json.Unmarshal(second.Body.Bytes(), &busy) != nil || busy.Reset || busy.Error == "" {
		t.Errorf("waiting call: status %d, response %q", second.Code, second.Body.String())
	}
	if got := second.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("waiting call: Content-Type %q", got)
	}

	close(release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("first call did not complete after release")
	}
	var success sandbox.MCPResponse
	if first.Code != 200 || json.Unmarshal(first.Body.Bytes(), &success) != nil || success.Reset || success.Error != "" || len(success.Result) == 0 {
		t.Fatalf("first call: status %d, response %q", first.Code, first.Body.String())
	}
}

func TestCallReportsBusyWhenBridgeGateTimesOut(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "amb") // Keep the Unix socket path short on macOS.
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "bridge.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	previousSocket := socket
	socket = path
	defer func() { socket = previousSocket }()

	entered := make(chan struct{})
	release := make(chan struct{})
	tool := fixtureTool{call: func(ctx context.Context) (actool.Result, error) {
		close(entered)
		select {
		case <-release:
			return actool.Text("ok"), nil
		case <-ctx.Done():
			return actool.Result{}, ctx.Err()
		}
	}}
	srv := &http.Server{Handler: bridgeHandler("server", nil, map[string]actool.CoreTool{"fixture": tool}, nil)}
	go srv.Serve(ln)
	defer srv.Close()

	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	firstDone := make(chan error, 1)
	go func() {
		resp, err := client.Post("http://mcp/rpc", "application/json", strings.NewReader(`{"server":"server","method":"call","name":"fixture","timeout_ms":30000}`))
		if err != nil {
			firstDone <- err
			return
		}
		defer resp.Body.Close()
		var out sandbox.MCPResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != http.StatusOK || out.Reset || out.Error != "" || len(out.Result) == 0 {
			firstDone <- fmt.Errorf("first call: status %d, response %+v, decode error %v", resp.StatusCode, out, err)
			return
		}
		firstDone <- nil
	}()
	defer func() {
		close(release)
		if err := <-firstDone; err != nil {
			t.Error(err)
		}
	}()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("first call did not enter the tool")
	}

	request, err := json.Marshal(sandbox.MCPRequest{Server: "server", Method: "call", Name: "other", TimeoutMS: 200})
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(request)
	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer readEnd.Close()
	defer writeEnd.Close()
	previousStdout := os.Stdout
	os.Stdout = writeEnd
	defer func() { os.Stdout = previousStdout }()
	if err := call(encoded); err != nil {
		t.Fatalf("call returned an error: %v", err)
	}
	if err := writeEnd.Close(); err != nil {
		t.Fatal(err)
	}
	stdout, err := io.ReadAll(readEnd)
	if err != nil {
		t.Fatal(err)
	}
	var out sandbox.MCPResponse
	if err := json.Unmarshal(stdout, &out); err != nil || out.Reset || out.Error != "MCP server busy: timed out waiting for an earlier call; session kept" {
		t.Fatalf("waiting call wrote %q, decode error %v", stdout, err)
	}
}
