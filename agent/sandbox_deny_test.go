package agent

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// TestSandboxEgressPolicyAppliesDenyRules is the panel-side half of #802:
// WebFetch, the shared browser and HTTP custom tools build their policy from
// SandboxRunInfo, so the block rules must travel with it.
func TestSandboxEgressPolicyAppliesDenyRules(t *testing.T) {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "802",
		ScopeDomains: []string{"example.com"},
		DenyRules: []sandbox.DenyRule{
			{Kind: "exact_domain", Pattern: "admin.example.com"},
			{Kind: "cidr", Pattern: "198.51.100.0/24"},
		},
	})
	pol := SandboxEgressPolicy(ctx)
	// Stub DNS: CheckURL now fails closed on a dual-A answer with IPv6 (the
	// #794 fix), and live DNS would make the positive case environment-dependent.
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "www.example.com" {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return nil, errors.New("nxdomain")
	}
	if err := pol.CheckURL(ctx, "https://admin.example.com/"); err == nil {
		t.Fatal("blocked host allowed by the panel egress policy")
	}
	if err := pol.CheckURL(ctx, "https://198.51.100.7/"); err == nil {
		t.Fatal("blocked CIDR allowed by the panel egress policy")
	}
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err != nil {
		t.Fatalf("allowed host denied by the panel egress policy: %v", err)
	}
}

// TestSandboxEgressPolicyFailsClosedOnBadDenyRule: an unparseable block rule
// must not widen egress. The fallback policy allows nothing.
func TestSandboxEgressPolicyFailsClosedOnBadDenyRule(t *testing.T) {
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{
		TaskID:       "802",
		ScopeDomains: []string{"example.com"},
		DenyRules:    []sandbox.DenyRule{{Kind: "cidr", Pattern: "not-a-cidr"}},
	})
	pol := SandboxEgressPolicy(ctx)
	if err := pol.CheckURL(ctx, "https://www.example.com/"); err == nil {
		t.Fatal("invalid deny rule did not fail closed")
	}
}
