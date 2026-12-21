package sandbox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// captureMCPDocker extends captureDocker so MCP container creation fails after
// ensureTaskStateCapture finishes, letting tests inspect the proxy built on
// the task's first MCP call.
type captureMCPDocker struct {
	captureDocker
}

func (f *captureMCPDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost && r.URL.Path == "/containers/create" && strings.HasPrefix(r.URL.Query().Get("name"), "artex-mcp-") {
		http.Error(w, "no MCP container on this fake", http.StatusInternalServerError)
		return
	}
	f.captureDocker.ServeHTTP(w, r)
}

func newCaptureMCPBackend(t *testing.T, f *captureMCPDocker) *DockerBackend {
	t.Helper()
	b := newFakeDockerBackend(t, f)
	ws, au := t.TempDir(), t.TempDir()
	b.cfg.WorkspaceRoot, b.cfg.HostWorkspaceRoot = ws, ws
	b.cfg.AuditRoot, b.cfg.HostAuditRoot = au, au
	b.cfg.CaptureUpstream = "artex:8788"
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": {Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}}
	return b
}

// An MCP call with capture on, as the first call of a task, must start the
// task proxy with the capture chain rather than waiting for an Exec call.
func TestDockerMCPStartsProxyWithCaptureOnFirstCall(t *testing.T) {
	f := &captureMCPDocker{}
	b := newCaptureMCPBackend(t, f)
	ca, _ := testCert(t, true)
	capCfg := &ExecCapture{CACertPEM: ca, Token: "token-1"}

	call := func(c *ExecCapture) {
		t.Helper()
		_, _ = b.MCP(t.Context(), "t-mcp-cap", MCPRequest{
			Server:       "fixture",
			Method:       "list",
			TimeoutMS:    5000,
			ScopeDomains: []string{"example.com"},
			Capture:      c,
		})
	}

	call(capCfg)
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("got %d proxy creates on first MCP call, want 1", len(proxies))
	}
	if !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") ||
		!slices.Contains(proxies[0], EnvCaptureToken+"=token-1") ||
		!slices.Contains(proxies[0], "ARTEX_CAPTURE_DIRECT_PORT=3129") {
		t.Fatalf("first MCP proxy env = %v, want capture chain settings", proxies[0])
	}
	if connects := f.networkConnects(); !slices.Contains(connects, DefaultCaptureNet) {
		t.Fatalf("first MCP proxy network connects = %v, want %q", connects, DefaultCaptureNet)
	}
	if !b.tasks["t-mcp-cap"].capture {
		t.Fatal("task capture state = false after capture-enabled MCP call, want true")
	}

	// Repeating with the same capture state keeps the existing proxy.
	call(capCfg)
	if proxies, _, _ = f.snapshot(); len(proxies) != 1 {
		t.Fatalf("identical MCP call recreated proxy: got %d creates, want 1", len(proxies))
	}

	// Turning capture off rebuilds the proxy without the capture chain.
	call(nil)
	proxies, _, _ = f.snapshot()
	if len(proxies) != 2 {
		t.Fatalf("MCP call after capture disabled: got %d proxy creates, want 2", len(proxies))
	}
	if slices.Contains(proxies[1], EnvCaptureUpstream+"=artex:8788") {
		t.Fatalf("proxy after capture disabled still has capture upstream: %v", proxies[1])
	}
}

func TestMCPRouteValidatesCapture(t *testing.T) {
	f := &captureMCPDocker{}
	b := newCaptureMCPBackend(t, f)
	ca, key := testCert(t, true)

	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	post := func(req MCPRequest) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(req)
		r := httptest.NewRequest(http.MethodPost, "/v1/tasks/t-mcp-route/mcp", strings.NewReader(string(raw)))
		r.Header.Set("Authorization", "Bearer token")
		w := httptest.NewRecorder()
		rs.Handler().ServeHTTP(w, r)
		return w
	}

	w := post(MCPRequest{
		Server:       "fixture",
		Method:       "list",
		TimeoutMS:    5000,
		ScopeDomains: []string{"example.com"},
		Capture:      &ExecCapture{CACertPEM: ca, Token: "token-1"},
	})
	if w.Code == http.StatusBadRequest {
		t.Fatalf("valid capture MCP request rejected: %d %s", w.Code, w.Body.String())
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 || !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") {
		t.Fatalf("MCP route proxies = %v, want 1 proxy with capture chain", proxies)
	}

	// Invalid capture CA (private key) must be rejected with 400 before touching Docker.
	w = post(MCPRequest{
		Server:       "fixture",
		Method:       "list",
		TimeoutMS:    5000,
		ScopeDomains: []string{"example.com"},
		Capture:      &ExecCapture{CACertPEM: key, Token: "token-1"},
	})
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid capture MCP request: status %d, want 400", w.Code)
	}
	if proxies, _, _ = f.snapshot(); len(proxies) != 1 {
		t.Fatalf("invalid capture MCP request rebuilt proxy: got %d creates, want 1", len(proxies))
	}
}
