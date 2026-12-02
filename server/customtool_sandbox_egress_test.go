package server

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

// sandboxRequired puts the process in ARTEX_SANDBOX=required mode for one test.
func sandboxRequired(t *testing.T) {
	t.Helper()
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
}

// canaryServer counts every request it receives. ip is the loopback address it
// listens on (127.0.0.1 or 127.0.0.2, both on lo).
func canaryServer(t *testing.T, ip string, h http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	hits := new(atomic.Int32)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if h != nil {
			h(w, r)
			return
		}
		_, _ = w.Write([]byte("CANARY_BODY"))
	}))
	ln, err := net.Listen("tcp", ip+":0")
	if err != nil {
		t.Fatalf("listen %s: %v", ip, err)
	}
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv, hits
}

func sandboxCtx(domains, cidrs []string) context.Context {
	return agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID: "custom-http-egress", ScopeDomains: domains, ScopeCIDRs: cidrs,
	})
}

func runHTTPSpec(t *testing.T, ctx context.Context, spec map[string]any) actool.Result {
	t.Helper()
	// The target policy that guards every http tool call: no control-plane rules, so the
	// sandbox scope is the layer under test.
	agent.SetTargetPolicy(credStaticRules(nil, nil), agent.ControlPlane{DBCaptured: true,
		InterfaceAddrs: func() ([]netip.Addr, error) { return []netip.Addr{netip.MustParseAddr("10.77.0.5")}, nil },
	}, false)
	t.Cleanup(func() { agent.SetTargetPolicy(nil, agent.ControlPlane{}, false) })
	raw, _ := json.Marshal(spec)
	res, err := (&Server{}).runHTTPTool(ctx, raw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	return res
}

// A URL outside the task scope is refused before any request leaves.
func TestSandboxHTTPToolRefusesOutOfScopeURL(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	ctx := sandboxCtx([]string{"allowed.example"}, nil)

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": srv.URL + "/secret"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("out-of-scope URL not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("out-of-scope server received %d request(s)", n)
	}
}

// A name in scope that resolves only to loopback is not dialed: the policy
// treats it as WebFetch does (loopback is denied unless listed in the CIDRs).
func TestSandboxHTTPToolRefusesScopedNameResolvingToLoopback(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	ctx := sandboxCtx([]string{"localhost"}, nil)

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://localhost:" + port + "/"})
	if !res.IsError || !strings.Contains(res.Flatten(), "egress denied") {
		t.Fatalf("scoped name resolving to loopback not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("loopback server received %d request(s)", n)
	}
}

// A redirect from an in-scope URL to a host outside the scope fails; the
// outside host never receives the request.
func TestSandboxHTTPToolRefusesRedirectOutOfScope(t *testing.T) {
	sandboxRequired(t)
	outside, outsideHits := canaryServer(t, "127.0.0.2", nil)
	inScope, inHits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, outside.URL+"/stolen", http.StatusFound)
	})
	ctx := sandboxCtx(nil, []string{"127.0.0.1/32"})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": inScope.URL + "/start"})
	// the http tool reports a generic failure; the hit counters below prove no request left
	if !res.IsError {
		t.Fatalf("out-of-scope redirect not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := inHits.Load(); n != 1 {
		t.Fatalf("in-scope server hits = %d, want 1", n)
	}
	if n := outsideHits.Load(); n != 0 {
		t.Fatalf("out-of-scope redirect target received %d request(s)", n)
	}
}

// A proxy configured on the tool is a connection the panel opens too: a proxy
// outside the scope is not dialed, even for an in-scope target.
func TestSandboxHTTPToolRefusesOutOfScopeProxy(t *testing.T) {
	sandboxRequired(t)
	target, targetHits := canaryServer(t, "127.0.0.1", nil)
	proxy, proxyHits := canaryServer(t, "127.0.0.2", nil)
	ctx := sandboxCtx(nil, []string{"127.0.0.1/32"})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": target.URL + "/", "proxy": proxy.URL})
	// the http tool reports a generic failure; the hit counters below prove no request left
	if !res.IsError {
		t.Fatalf("out-of-scope proxy not refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := proxyHits.Load(); n != 0 {
		t.Fatalf("out-of-scope proxy received %d request(s)", n)
	}
	if n := targetHits.Load(); n != 0 {
		t.Fatalf("target received %d request(s) around the proxy", n)
	}
}

// An in-scope URL still works under the sandbox (loopback listed in the scope
// CIDRs, the seam the WebFetch sandbox test uses).
func TestSandboxHTTPToolAllowsInScopeURL(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	ctx := sandboxCtx(nil, []string{"127.0.0.1/32"})

	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": srv.URL + "/ok"})
	if res.IsError || !strings.Contains(res.Flatten(), "CANARY_BODY") {
		t.Fatalf("in-scope URL refused: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("in-scope server hits = %d, want 1", n)
	}
}

// Sandbox off: the tool behaves as before, a loopback URL with no task scope
// and a redirect to another loopback host both go through.
func TestHTTPToolSandboxOffUnchanged(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(nil)
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	other, otherHits := canaryServer(t, "127.0.0.2", nil)
	srv, hits := canaryServer(t, "127.0.0.1", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/next", http.StatusFound)
	})

	res := runHTTPSpec(t, context.Background(), map[string]any{"method": "GET", "url": srv.URL + "/"})
	if res.IsError || !strings.Contains(res.Flatten(), "CANARY_BODY") {
		t.Fatalf("sandbox-off call changed: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if hits.Load() != 1 || otherHits.Load() != 1 {
		t.Fatalf("hits = %d/%d, want 1/1", hits.Load(), otherHits.Load())
	}
}

// customHTTPToolRow creates a Kind:"http" custom tool bound to the worker only,
// removed when the test ends.
