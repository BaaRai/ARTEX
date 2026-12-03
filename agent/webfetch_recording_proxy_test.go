package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// recordingProxyCtx is a sandbox run scoped to allowed.example only. Loopback is
// deliberately absent, so a dial to the recording proxy is denied unless the
// exemption for the tool's own proxy applies.
func recordingProxyCtx(answers map[string]string) context.Context {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-recording-proxy",
		ScopeDomains: []string{"allowed.example"},
	})
	return sandbox.WithResolver(ctx, offlineResolver(answers))
}

// callWebFetchCA runs WebFetch with a recording-proxy CA (non-empty marks the
// recording proxy; see Manager.ProxyCACert).
func callWebFetchCA(t *testing.T, ctx context.Context, proxy, caCert, u string) (string, bool) {
	t.Helper()
	tools := withWebFetch(ctx, nil, proxy, caCert)
	if len(tools) != 1 || tools[0].Name() != "WebFetch" {
		t.Fatalf("withWebFetch built %d tools", len(tools))
	}
	res, err := tools[0].Call(ctx, json.RawMessage(fetchInputJSON(u)), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten(), res.IsError
}

// The recording proxy is a loopback address outside the task scope. WebFetch is
// configured with it (and its CA), so the sandbox dialer must allow the dial to
// the proxy while still refusing every other loopback target.
func TestSandboxWebFetchReachesRecordingProxyOutsideScope(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	const target = "http://allowed.example/start"
	proxy, seen := redirectProxy(t, "", "")
	// The CA path need not exist for a plain-HTTP proxy; non-empty is the
	// recording-proxy signal this tool was configured with.
	text, isErr := callWebFetchCA(t, recordingProxyCtx(map[string]string{"allowed.example": "203.0.113.10"}), proxy.URL, "/nonexistent/recording-ca.pem", target)
	if isErr || !strings.Contains(text, "PROXIED_BODY") {
		t.Fatalf("want the fetch through the recording proxy, got isError=%v text=%q", isErr, text)
	}
	if got := seen(); len(got) != 1 || got[0] != target {
		t.Fatalf("proxy log = %q, want only %s", got, target)
	}
}

// Without a recording proxy configured for this tool, a direct dial to the
// recording proxy's address is still refused: the exemption is bound to the
// WebFetch transport that carries the proxy, not to the process.
func TestSandboxScopeDialContextRefusesDirectDialToRecordingProxy(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("direct-dial", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	dialled := false
	dial := sandboxScopeDialContext(pol, "", func(context.Context, string, string) (net.Conn, error) {
		dialled = true
		return nil, nil
	})
	if _, err := dial(context.Background(), "tcp", "127.0.0.1:8788"); err == nil {
		t.Fatal("a direct dial to 127.0.0.1:8788 was allowed without a recording proxy")
	} else if !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("refusal does not name the target: %v", err)
	}
	if dialled {
		t.Fatal("the dial reached the network instead of being refused by the policy")
	}
}

// When the recording proxy fails, the run does not retry directly: the target
// is reachable (loopback is in scope here) but DisableDirectRetry keeps WebFetch
// from leaving without the proxy.
func TestSandboxWebFetchRecordingProxyNoDirectRetry(t *testing.T) {
	pinNoiseOff(t)
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("DIRECT_RETRY_BODY"))
	}))
	t.Cleanup(origin.Close)

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "wf-recording-proxy-retry",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"127.0.0.1/32"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{"allowed.example": "127.0.0.1"}))

	// A proxy that accepts and immediately closes, so the fetch fails with a
	// proxy-shaped error a direct retry would normally follow.
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dead.Close() })
	go func() {
		for {
			conn, err := dead.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	text, isErr := callWebFetchCA(t, ctx, "http://"+dead.Addr().String(), "/nonexistent/recording-ca.pem", origin.URL)
	if !isErr {
		t.Fatalf("want the failed recording proxy to fail the fetch, got %q", text)
	}
	if strings.Contains(text, "sandbox WebFetch blocked") {
		t.Fatalf("the recording proxy was blocked instead of dialled: %s", text)
	}
	if hits.Load() != 0 {
		t.Fatalf("the direct retry reached the origin %d time(s)", hits.Load())
	}
}

// The exemption is the proxy's host:port, parsed from the configured URL: not
// the URL itself and not a global proxy.
func TestRecordingProxyDialAddr(t *testing.T) {
	const ca = "/ca.pem"
	for _, tc := range []struct{ name, proxy, ca, want string }{
		{name: "scheme and port", proxy: "http://127.0.0.1:8788", ca: ca, want: "127.0.0.1:8788"},
		{name: "credentials dropped", proxy: "http://user:pass@127.0.0.1:8788", ca: ca, want: "127.0.0.1:8788"},
		{name: "default http port", proxy: "http://127.0.0.1", ca: ca, want: "127.0.0.1:80"},
		{name: "no recording CA", proxy: "http://127.0.0.1:8788", ca: "", want: ""},
		{name: "no proxy", proxy: "", ca: ca, want: ""},
		{name: "not an HTTP proxy", proxy: "socks5://127.0.0.1:1080", ca: ca, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := recordingProxyDialAddr(tc.proxy, tc.ca); got != tc.want {
				t.Fatalf("recordingProxyDialAddr(%q, %q) = %q, want %q", tc.proxy, tc.ca, got, tc.want)
			}
		})
	}
}
