package agent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

type healthStubRunner struct {
	mu          sync.Mutex
	healthCalls atomic.Int32
	resp        sandbox.HealthResponse
	err         error
	gate        chan struct{}
}

func (r *healthStubRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}

func (r *healthStubRunner) CancelExec(context.Context, string, string) error { return nil }

func (r *healthStubRunner) Health(ctx context.Context) (sandbox.HealthResponse, error) {
	r.healthCalls.Add(1)
	if r.gate != nil {
		select {
		case <-r.gate:
		case <-ctx.Done():
			return sandbox.HealthResponse{}, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resp, r.err
}

func (r *healthStubRunner) setHealth(resp sandbox.HealthResponse, err error) {
	r.mu.Lock()
	r.resp = resp
	r.err = err
	r.mu.Unlock()
}

// TestSandboxEgressPolicyEnforcesRunnerNeverCIDRsUnderRFC1918Scope verifies
// that runner-reported HealthResponse.NeverCIDRs (Docker/K8s infrastructure
// subnets, gateways, loopback, and NAT64/6to4 forms) are wired into
// SandboxEgressPolicy and block panel tools even when a broad RFC1918 scope
// such as 172.16.0.0/12 is approved, while non-never targets inside that scope
// remain allowed.
func TestSandboxEgressPolicyEnforcesRunnerNeverCIDRsUnderRFC1918Scope(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	runner := &healthStubRunner{
		resp: sandbox.HealthResponse{
			OK:     true,
			Docker: true,
			NeverCIDRs: []string{
				"0.0.0.0/8",
				"127.0.0.0/8",
				"169.254.0.0/16",
				"::/128",
				"::1/128",
				"::ffff:0:0/96",
				"64:ff9b:1::/48",
				"172.18.0.0/16",
				"172.19.0.0/16",
				"172.17.0.1/32",
			},
		},
	}
	SetSandboxExecutor(&SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: runner,
	})

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "never-rfc1918",
		ScopeDomains: []string{"lab.internal"},
		ScopeCIDRs:   []string{"172.16.0.0/12", "64:ff9b::/96", "2002::/16"},
	})
	ctx = sandbox.WithResolver(ctx, offlineResolver(map[string]string{
		"runner.lab.internal": "172.18.0.5",
		"target.lab.internal": "172.20.0.10",
	}))

	pol := SandboxEgressPolicy(ctx)

	// Runner infrastructure subnets, bridge gateway, loopback, and translated
	// IPv6 forms must all be blocked despite the RFC1918 scope.
	blockedTargets := []string{
		"172.18.0.5",
		"172.19.1.2",
		"172.17.0.1",
		"127.0.0.1",
		"64:ff9b::172.18.0.5",
		"2002:ac12:0005::1",
		"64:ff9b:1::1",
		"runner.lab.internal",
	}
	for _, target := range blockedTargets {
		if _, err := pol.ResolveAndCheck(ctx, target); err == nil {
			t.Errorf("ResolveAndCheck(%q) allowed despite runner NeverCIDRs", target)
		}
		host := target
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if err := pol.CheckURL(ctx, "http://"+host+":8789/v1/health"); err == nil {
			t.Errorf("CheckURL(%q) allowed despite runner NeverCIDRs", target)
		}
		if addr, err := netip.ParseAddr(target); err == nil {
			if pol.HostInScope(target) {
				t.Errorf("HostInScope(%q) = true despite runner NeverCIDRs", target)
			}
			if err := pol.CheckURLPinned(ctx, "http://"+host+":8789/v1/health", addr); err == nil {
				t.Errorf("CheckURLPinned(%q) allowed despite runner NeverCIDRs", target)
			}
		} else if err := pol.CheckURLPinned(ctx, "http://"+host+":8789/v1/health", netip.MustParseAddr("172.18.0.5")); err == nil {
			t.Errorf("CheckURLPinned(%q, 172.18.0.5) allowed despite runner NeverCIDRs", target)
		}
	}

	// Normal in-scope RFC1918 targets outside NeverCIDRs must stay allowed
	// (confirming ::ffff:0:0/96 in NeverCIDRs never collapsed to 0.0.0.0/0).
	for _, allowed := range []string{"172.20.0.10", "target.lab.internal"} {
		if _, err := pol.ResolveAndCheck(ctx, allowed); err != nil {
			t.Errorf("ResolveAndCheck(%q) = %v, want allowed", allowed, err)
		}
		if err := pol.CheckURL(ctx, "http://"+allowed+"/"); err != nil {
			t.Errorf("CheckURL(%q) = %v, want allowed", allowed, err)
		}
	}

	// WebFetch uses SandboxEgressPolicy and must block runner subnet URLs
	// before making any outbound connection.
	pinNoiseOff(t)
	body, failed := callWebFetch(t, ctx, "", "http://172.18.0.5:8789/v1/health")
	if !failed || !strings.Contains(body, "sandbox WebFetch blocked") {
		t.Fatalf("WebFetch to runner subnet: failed=%v body=%q, want blocked", failed, body)
	}
}

// TestSandboxEgressPolicyPreservesExplicitLoopbackSeamWithoutRunner verifies
// that common hard denies (metadata, unspecified, link-local, RFC 8215 NAT64,
// 6to4 loopback/metadata, management networks) are enforced even without a live
// runner, while explicit 127.0.0.1/32 and ::1/128 test seams continue to work.
func TestSandboxEgressPolicyPreservesExplicitLoopbackSeamWithoutRunner(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired})

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "loopback-seam",
		ScopeCIDRs: []string{"127.0.0.1/32", "::1/128", "172.16.0.0/12", "2002::/16"},
		NeverCIDRs: []string{"172.18.0.0/16"},
	})
	pol := SandboxEgressPolicy(ctx)

	for _, allowed := range []string{"127.0.0.1", "::1", "172.20.0.10"} {
		if _, err := pol.ResolveAndCheck(ctx, allowed); err != nil {
			t.Errorf("ResolveAndCheck(%q) = %v, want allowed", allowed, err)
		}
	}
	for _, blocked := range []string{
		"172.18.0.5",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.1",
		"64:ff9b:1::1",
		"2002:7f00:0001::1",
		"2002:a9fe:a9fe::1",
	} {
		if _, err := pol.ResolveAndCheck(ctx, blocked); err == nil {
			t.Errorf("ResolveAndCheck(%q) allowed, want denied", blocked)
		}
	}

	// Broad 0.0.0.0/0 / ::/0 scope still refuses loopback without an explicit
	// loopback CIDR.
	wideCtx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "wide-seam",
		ScopeCIDRs: []string{"0.0.0.0/0", "::/0"},
	})
	widePol := SandboxEgressPolicy(wideCtx)
	for _, blocked := range []string{"127.0.0.1", "::1", "169.254.169.254"} {
		if _, err := widePol.ResolveAndCheck(wideCtx, blocked); err == nil {
			t.Errorf("wide scope ResolveAndCheck(%q) allowed, want denied", blocked)
		}
	}
}

// TestSandboxExecutorNeverCIDRsCachingAndFallback verifies singleflight health
// fetching, caching, and retention of last-known-good runner NeverCIDRs across
// transient health errors or empty responses, including across Reload.
func TestSandboxExecutorNeverCIDRsCachingAndFallback(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	gate := make(chan struct{})
	runner := &healthStubRunner{
		resp: sandbox.HealthResponse{
			OK:         true,
			Docker:     true,
			NeverCIDRs: []string{"172.28.0.0/16"},
		},
		gate: gate,
	}
	ex := &SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: runner,
	}
	SetSandboxExecutor(ex)

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:     "cache-test",
		ScopeCIDRs: []string{"172.16.0.0/12"},
		RefreshScope: func(context.Context) ([]string, []string, error) {
			return nil, []string{"172.16.0.0/12"}, nil
		},
	})

	// Launch concurrent callers while Health is blocked; singleflight must
	// issue only one Health call and all callers must receive 172.28.0.0/16.
	const workers = 6
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			pol := SandboxEgressPolicy(ctx)
			if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
				errs <- errors.New("172.28.0.9 unexpectedly allowed")
			}
		}()
	}
	// Wait until the single Health call has entered, then release it.
	deadline := time.Now().Add(2 * time.Second)
	for runner.healthCalls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	close(gate)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if got := runner.healthCalls.Load(); got != 1 {
		t.Fatalf("concurrent SandboxEgressPolicy called Health %d times, want 1", got)
	}

	// Expire cache and make Health fail / return empty: previously cached
	// NeverCIDRs must be retained and still enforced across Reload.
	ex.neverMu.Lock()
	ex.neverFetched = time.Now().Add(-2 * sandboxNeverCacheTTL)
	ex.neverMu.Unlock()
	runner.setHealth(sandbox.HealthResponse{OK: true, Docker: true}, nil)

	pol := SandboxEgressPolicy(ctx)
	if _, err := pol.ResolveAndCheck(ctx, "172.28.0.9"); err == nil {
		t.Fatal("cached runner NeverCIDRs dropped after empty Health response")
	}
	if _, err := pol.ResolveAndCheck(ctx, "172.20.0.9"); err != nil {
		t.Fatalf("in-scope non-never IP denied after empty Health response: %v", err)
	}

	// Direct UpdateNeverCIDRs updates the cache and ignores empty lists.
	ex.UpdateNeverCIDRs([]string{"172.30.0.0/16", "not-a-cidr", "::ffff:172.31.0.0/112"})
	ex.UpdateNeverCIDRs(nil)
	got := ex.NeverPrefixes(ctx)
	for _, want := range []string{"172.30.0.0/16", "172.31.0.0/16"} {
		pfx := netip.MustParsePrefix(want)
		found := false
		for _, p := range got {
			if p == pfx {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("NeverPrefixes() = %v, missing %s", got, want)
		}
	}
}
