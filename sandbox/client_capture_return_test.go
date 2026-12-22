package sandbox

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestClientRoutedCaptureRejectsLegacyRunnerBeforeExecution(t *testing.T) {
	for _, operation := range []string{"exec", "mcp"} {
		t.Run(operation, func(t *testing.T) {
			var executed atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/health":
					// A legacy runner has no capture_return_proxy capability.
					_, _ = w.Write([]byte(`{"ok":true,"docker":true}`))
				default:
					executed.Store(true)
					_, _ = w.Write([]byte(`{}`))
				}
			}))
			defer srv.Close()
			client := NewClient(srv.URL, "")
			capture := &ExecCapture{CACertPEM: "public test CA", Token: "capture-token", UpstreamProxy: "http://target-gateway:3128"}
			var err error
			if operation == "exec" {
				_, err = client.Exec(context.Background(), "t1", ExecRequest{Argv: []string{"true"}, Capture: capture})
			} else {
				_, err = client.MCP(context.Background(), "t1", MCPRequest{Server: "fixture", Method: "list", Capture: capture})
			}
			if err == nil {
				t.Fatal("legacy runner accepted routed capture without advertising support")
			}
			if executed.Load() {
				t.Fatal("request reached a runner that cannot enforce its capture return route")
			}
		})
	}
}

func TestClientRoutedCaptureChecksCurrentRunnerCapability(t *testing.T) {
	var healthCalls, executions atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			healthCalls.Add(1)
			_, _ = w.Write([]byte(`{"capture_return_proxy":true,"ok":true,"docker":true}`))
			return
		}
		executions.Add(1)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	client := NewClient(srv.URL, "")
	req := ExecRequest{Argv: []string{"true"}, Capture: &ExecCapture{CACertPEM: "public test CA", Token: "capture-token", UpstreamProxy: "http://target-gateway:3128"}}
	if _, err := client.Exec(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	if healthCalls.Load() != 1 || executions.Load() != 1 {
		t.Fatalf("health calls=%d executions=%d", healthCalls.Load(), executions.Load())
	}
}
