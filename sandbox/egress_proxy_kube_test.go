package sandbox

import (
	"context"
	"testing"
)

// The Kubernetes proxy pod receives the upstream as ARTEX_UPSTREAM_PROXY, never
// as HTTP_PROXY: the pod's own listeners must stay local and only its outbound
// dials leave through the upstream.
func TestKubeProxyPodCarriesUpstream(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()

	kt, err := b.ensureTask(ctx, "ku1", []string{"allowed.example"}, nil, nil, "socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	pod := f.obj("pods", kt.proxyPod)
	if pod == nil {
		t.Fatalf("proxy pod %q was not created", kt.proxyPod)
	}
	env := envOf(dig(pod, "spec", "containers", 0))
	if got := env["ARTEX_UPSTREAM_PROXY"]; got != "socks5://127.0.0.1:9050" {
		t.Fatalf("ARTEX_UPSTREAM_PROXY = %q, want the configured upstream", got)
	}
	for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if got := env[n]; got != "" {
			t.Fatalf("proxy pod must not get its own %s: %q", n, got)
		}
	}
	// The scope the proxy enforces is unchanged by the upstream.
	if got := env["ARTEX_SCOPE_DOMAINS"]; got != "allowed.example" {
		t.Fatalf("ARTEX_SCOPE_DOMAINS = %q", got)
	}
}

// Without an upstream the pod carries no ARTEX_UPSTREAM_PROXY at all.
func TestKubeProxyPodOmitsUpstreamWhenUnset(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)

	kt, err := b.ensureTask(context.Background(), "ku0", []string{"allowed.example"}, nil, nil, "")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	env := envOf(dig(f.obj("pods", kt.proxyPod), "spec", "containers", 0))
	if got, ok := env["ARTEX_UPSTREAM_PROXY"]; ok {
		t.Fatalf("unexpected ARTEX_UPSTREAM_PROXY = %q", got)
	}
}

// A changed upstream must produce a new proxy pod: the value is part of the pod
// spec and immutable once created, so the old pod would keep the old exit.
func TestKubeUpstreamChangeReplacesProxyPod(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)
	ctx := context.Background()

	first, err := b.ensureTask(ctx, "ku2", []string{"allowed.example"}, nil, nil, "socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	firstPod := first.proxyPod

	second, err := b.ensureTask(ctx, "ku2", []string{"allowed.example"}, nil, nil, "socks5://proxy.example:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if second.proxyPod == firstPod {
		t.Fatal("proxy pod was reused after the upstream changed")
	}
	env := envOf(dig(f.obj("pods", second.proxyPod), "spec", "containers", 0))
	if got := env["ARTEX_UPSTREAM_PROXY"]; got != "socks5://proxy.example:9050" {
		t.Fatalf("new pod ARTEX_UPSTREAM_PROXY = %q", got)
	}

	// Same upstream again: the pod is reused, not churned on every exec.
	before := f.count("pods")
	third, err := b.ensureTask(ctx, "ku2", []string{"allowed.example"}, nil, nil, "socks5://proxy.example:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if third.proxyPod != second.proxyPod {
		t.Fatal("proxy pod was replaced although nothing changed")
	}
	if got := f.count("pods"); got != before {
		t.Fatalf("pod count changed on an unchanged exec: %d -> %d", before, got)
	}
}

// The worker pod must never receive the upstream: it points at its own task
// egress proxy (which holds the upstream), so its HTTP_PROXY is the proxy
// service, and ARTEX_UPSTREAM_PROXY is absent.
func TestKubeWorkerPodHasNoUpstream(t *testing.T) {
	f, srv := newFakeKubeAPI(t)
	b := newTestKubeBackend(t, f, srv)

	kt, err := b.ensureTask(context.Background(), "ku3", []string{"allowed.example"}, nil, nil, "socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	env := envOf(dig(f.obj("pods", kt.workerPod), "spec", "containers", 0))
	if got := env["ARTEX_UPSTREAM_PROXY"]; got != "" {
		t.Fatalf("worker pod must not carry ARTEX_UPSTREAM_PROXY: %q", got)
	}
	// The worker's egress is the task proxy, not the upstream directly.
	if got, want := env["HTTP_PROXY"], "http://10.43.0.11:3128"; got != want {
		t.Fatalf("worker HTTP_PROXY = %q, want its task proxy %q", got, want)
	}
}
