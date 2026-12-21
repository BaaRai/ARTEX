package sandbox

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// mcpCaptureBackend is a runner with a capture upstream and one administrator
// MCP profile, the setup a stdio MCP container needs.
func mcpCaptureBackend(t *testing.T, upstream string) (*DockerBackend, *captureDocker, string) {
	t.Helper()
	f := &captureDocker{}
	b, au := newCaptureBackend(t, f, upstream)
	b.cfg.MCPProfiles = map[string]MCPProfile{"fixture": {Image: "test:local", Command: "/usr/bin/python3", MemoryMiB: 512}}
	return b, f, au
}

func mcpCaptureState(t *testing.T) *ExecCapture {
	t.Helper()
	ca, _ := testCert(t, true)
	return &ExecCapture{CACertPEM: ca, Token: "token-1"}
}

// TestMCPCaptureStartsChainedProxy is the defect: a task whose first call is an
// MCP call used to start the egress proxy without the recording chain, so the
// MCP container's traffic was not recorded until an exec request replaced the
// proxy.
func TestMCPCaptureStartsChainedProxy(t *testing.T) {
	b, f, au := mcpCaptureBackend(t, "artex:8788")
	// The call itself cannot reach a bridge container under the fake Docker API;
	// the state this test is about is created before the call is attempted.
	_, _ = b.MCP(context.Background(), "t1", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000, Capture: mcpCaptureState(t)})

	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 || !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") || !slices.Contains(proxies[0], EnvCaptureToken+"=token-1") {
		t.Fatalf("proxy env = %v, want the capture chain from the first MCP call", proxies)
	}
	if got := f.networkConnects(); !slices.Contains(got, DefaultCaptureNet) {
		t.Fatalf("proxy network connects = %v, want the capture network", got)
	}
	// A chained proxy terminates HTTPS with the recording CA, so the container
	// has to mount it and trust it, or every HTTPS request from the MCP server
	// fails its certificate check.
	mcps := f.mcpCreates()
	if len(mcps) != 1 {
		t.Fatalf("MCP container creates = %d, want 1", len(mcps))
	}
	wantBind := b.hostCaptureDir(context.Background(), "t1") + ":" + WorkerCaptureDir + ":ro"
	if !slices.Contains(mcps[0].Binds, wantBind) {
		t.Fatalf("MCP container binds = %v, want %q", mcps[0].Binds, wantBind)
	}
	for _, key := range captureEnvNames {
		if got := envValue(mcps[0].Env, key); got != WorkerCaptureDir+"/"+captureCAFile {
			t.Fatalf("%s = %q, want the capture CA", key, got)
		}
	}
	caPath := filepath.Join(au, "_capture-ca", "t1", captureCAFile)
	if fi, err := os.Stat(caPath); err != nil || fi.Size() == 0 {
		t.Fatalf("capture CA not written for the MCP call: %v", err)
	}
}

// TestMCPWithoutCaptureKeepsTheChain pins the other direction: an MCP call that
// carries no capture state must not turn off a chain an exec request started.
func TestMCPWithoutCaptureKeepsTheChain(t *testing.T) {
	b, f, _ := mcpCaptureBackend(t, "artex:8788")
	ctx := context.Background()
	if _, err := b.ensureTaskCapture(ctx, "t2", nil, nil, nil, &captureRequest{on: true, token: "token-1"}); err != nil {
		t.Fatal(err)
	}
	_, _ = b.MCP(ctx, "t2", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000})

	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("an MCP call without capture state recreated the proxy: %d creates", len(proxies))
	}
	mcps := f.mcpCreates()
	if len(mcps) != 1 {
		t.Fatalf("MCP container creates = %d, want 1", len(mcps))
	}
	// The task is chained, so the container still trusts the CA: the chain was
	// started by the exec request, not by this call.
	if got := envValue(mcps[0].Env, "SSL_CERT_FILE"); got != WorkerCaptureDir+"/"+captureCAFile {
		t.Fatalf("SSL_CERT_FILE = %q, want the capture CA of the chained task", got)
	}
}

// TestMCPCaptureChangesTheContainerFingerprint pins the container that existed
// before capture turned on: it does not trust the recording CA, so the capture
// state is part of its configuration fingerprint. The fingerprint is the label
// the runner stores, and comparing it is independent of the fake's exec path,
// which cannot complete a call and so removes the container it created.
func TestMCPCaptureChangesTheContainerFingerprint(t *testing.T) {
	b, f, _ := mcpCaptureBackend(t, "artex:8788")
	ctx := context.Background()
	_, _ = b.MCP(ctx, "t3", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000})
	mcps := f.mcpCreates()
	if len(mcps) != 1 {
		t.Fatalf("MCP container creates = %d, want 1", len(mcps))
	}
	without := mcps[0].Labels[labelMCPConfig]
	if without == "" {
		t.Fatal("the container carries no configuration fingerprint")
	}
	if got := envValue(mcps[0].Env, "SSL_CERT_FILE"); got != "" {
		t.Fatalf("a container created before capture trusts %q", got)
	}
	// The same capture state reuses the container: the fingerprint does not move.
	_, _ = b.MCP(ctx, "t3", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000})
	if got := f.mcpCreates(); len(got) != 2 || got[1].Labels[labelMCPConfig] != without {
		t.Fatalf("an unchanged capture state changed the fingerprint: %+v", got)
	}
	// Turning capture on moves it, which is what replaces the container.
	_, _ = b.MCP(ctx, "t3", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000, Capture: mcpCaptureState(t)})
	mcps = f.mcpCreates()
	if len(mcps) != 3 || mcps[2].Labels[labelMCPConfig] == without {
		t.Fatalf("enabling capture kept the fingerprint %q", without)
	}
	if got := envValue(mcps[2].Env, "SSL_CERT_FILE"); got != WorkerCaptureDir+"/"+captureCAFile {
		t.Fatalf("replacement SSL_CERT_FILE = %q, want the capture CA", got)
	}
}

// TestMCPCaptureWithoutUpstreamUnchanged keeps a runner with no capture
// upstream exactly as before: no chain, no mount, no CA variables.
func TestMCPCaptureWithoutUpstreamUnchanged(t *testing.T) {
	b, f, _ := mcpCaptureBackend(t, "")
	_, _ = b.MCP(context.Background(), "t4", MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 1000, Capture: mcpCaptureState(t)})

	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 || hasEnv(proxies[0], EnvCaptureUpstream) || hasEnv(proxies[0], EnvCaptureToken) {
		t.Fatalf("proxy env = %v, want no capture", proxies)
	}
	mcps := f.mcpCreates()
	if len(mcps) != 1 {
		t.Fatalf("MCP container creates = %d, want 1", len(mcps))
	}
	for _, key := range captureEnvNames {
		if got := envValue(mcps[0].Env, key); got != "" {
			t.Fatalf("%s = %q, want no capture CA without a capture upstream", key, got)
		}
	}
	for _, bind := range mcps[0].Binds {
		if strings.Contains(bind, "_capture-ca") {
			t.Fatalf("MCP container binds = %v, want no capture mount", mcps[0].Binds)
		}
	}
}
