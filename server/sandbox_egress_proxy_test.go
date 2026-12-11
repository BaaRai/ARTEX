package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// The sandbox only carries the global proxy when traffic capture is off.
//
// With capture on, the capture proxy is the agent's own egress and already has
// the global proxy as its upstream (SetUpstreamProxy), so passing it down again
// would stack a second hop. With capture off, nothing else applies the global
// proxy to a task's Bash and tools, which is the gap this closes.
func TestSandboxEgressProxyOnlyWhenCaptureOff(t *testing.T) {
	cases := []struct {
		name    string
		proxy   string
		capture bool
		want    string
	}{
		{"capture off, loopback proxy", "socks5://127.0.0.1:9050", false, "socks5://artex-host-gateway:9050"},
		{"capture off, localhost proxy", "http://localhost:3128", false, "http://artex-host-gateway:3128"},
		{"capture off, remote proxy", "http://proxy.example:3128", false, "http://proxy.example:3128"},
		{"capture off, no proxy", "", false, ""},
		{"capture on, loopback proxy", "socks5://127.0.0.1:9050", true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &Manager{globalProxy: c.proxy, trafficOn: c.capture}
			if got := sandboxEgressProxyFor(m); got != c.want {
				t.Fatalf("sandboxEgressProxyFor(proxy=%q, capture=%v) = %q, want %q",
					c.proxy, c.capture, got, c.want)
			}
		})
	}
	// A nil manager (panel not fully built) must not panic or invent a proxy.
	if got := sandboxEgressProxyFor(nil); got != "" {
		t.Fatalf("nil manager = %q, want empty", got)
	}
}

// withGlobalEgressProxy must only set the proxy: the task's scope is what the
// egress proxy enforces, and it has to survive untouched.
func TestWithGlobalEgressProxyKeepsScope(t *testing.T) {
	m := &Manager{globalProxy: "socks5://127.0.0.1:9050"}
	info := agent.SandboxRunInfo{
		TaskID:       "42",
		TaskDir:      "/app/data/tasks/42",
		ScopeDomains: []string{"allowed.example"},
		ScopeCIDRs:   []string{"203.0.113.0/24"},
	}
	got := withGlobalEgressProxy(m, info)
	if got.EgressProxy != "socks5://artex-host-gateway:9050" {
		t.Fatalf("EgressProxy = %q", got.EgressProxy)
	}
	if got.TaskID != info.TaskID || got.TaskDir != info.TaskDir {
		t.Fatalf("identity changed: %+v", got)
	}
	if len(got.ScopeDomains) != 1 || got.ScopeDomains[0] != "allowed.example" {
		t.Fatalf("domains changed: %v", got.ScopeDomains)
	}
	if len(got.ScopeCIDRs) != 1 || got.ScopeCIDRs[0] != "203.0.113.0/24" {
		t.Fatalf("cidrs changed: %v", got.ScopeCIDRs)
	}
}

// The host name the panel substitutes must match the alias the runner maps to the
// Docker host gateway; if the two drift, a loopback proxy becomes unreachable
// from inside the task and only fails at connect time.
func TestSandboxEgressGatewayHostMatchesRunnerDefault(t *testing.T) {
	if sandboxEgressGatewayHost != "artex-host-gateway" {
		t.Fatalf("gateway host = %q, want artex-host-gateway", sandboxEgressGatewayHost)
	}
	// Keep this in sync with defaultEgressHostAlias in cmd/artex-runner/main.go.
	const runnerDefaultAlias = "artex-host-gateway:host-gateway"
	host, ip, ok := strings.Cut(runnerDefaultAlias, ":")
	if !ok || host != sandboxEgressGatewayHost || ip != "host-gateway" {
		t.Fatalf("runner default alias %q does not map %q to host-gateway",
			runnerDefaultAlias, sandboxEgressGatewayHost)
	}
}
