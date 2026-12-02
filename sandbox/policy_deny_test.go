package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func fixedResolver(hosts map[string]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		if ip, ok := hosts[host]; ok {
			return []netip.Addr{netip.MustParseAddr(ip)}, nil
		}
		return nil, errors.New("nxdomain")
	}
}

// TestEgressDenyRulesNarrowAllowlists pins the block-wins contract for the
// sandbox side of #802: a rule denies even when the same host or address is
// allowed, and any resolved address covered by a rule denies the whole name.
func TestEgressDenyRulesNarrowAllowlists(t *testing.T) {
	pol, err := NewEgressPolicy("task-802", []string{"example.com"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{
		{Kind: "exact_domain", Pattern: "Admin.Example.COM."},
		{Kind: "domain_suffix", Pattern: "*.blocked.example.com"},
		{Kind: "fuzzy_domain", Pattern: "EVIL"},
		{Kind: "exact_ip", Pattern: "203.0.113.5"},
		{Kind: "cidr", Pattern: "198.51.100.0/24"},
	}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	pol.Resolver = fixedResolver(map[string]string{
		"www.example.com":        "93.184.216.34",
		"notblocked.example.com": "93.184.216.35",
		"ipdeny.example.com":     "203.0.113.5",
		"cidrdeny.example.com":   "198.51.100.7",
	})

	denied := []string{
		"admin.example.com",     // exact, and inside the allowed suffix
		"blocked.example.com",   // suffix root
		"a.blocked.example.com", // suffix subdomain
		"evil.example.com",      // fuzzy
		"not-evil.example.com",  // fuzzy is a substring match, case-folded
		"ipdeny.example.com",    // resolves to the blocked exact IP
		"cidrdeny.example.com",  // resolves into the blocked CIDR
		"203.0.113.5",           // literal IP, exact block wins over the allowed CIDR
		"198.51.100.9",          // literal IP inside the blocked CIDR
	}
	for _, h := range denied {
		if _, err := pol.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("%q was allowed despite a block rule", h)
		}
	}

	allowed := []string{
		"www.example.com",
		"notblocked.example.com", // does not end on the .blocked.example.com label boundary
		"203.0.113.6",            // inside the allowed CIDR, no block matches
	}
	for _, h := range allowed {
		if _, err := pol.ResolveAndCheck(context.Background(), h); err != nil {
			t.Errorf("%q denied but no block rule matches: %v", h, err)
		}
	}

	for _, raw := range []string{
		"https://admin.example.com/",
		"https://203.0.113.5/",
		"https://cidrdeny.example.com/",
	} {
		if err := pol.CheckURL(context.Background(), raw); err == nil {
			t.Errorf("CheckURL(%q) allowed despite a block rule", raw)
		}
	}
	for _, raw := range []string{
		"https://www.example.com/",
		"http://203.0.113.6/",
	} {
		if err := pol.CheckURL(context.Background(), raw); err != nil {
			t.Errorf("CheckURL(%q) denied but no block rule matches: %v", raw, err)
		}
	}
}

func TestEgressDenyEmptyIsNoOp(t *testing.T) {
	pol, err := NewEgressPolicy("task-802", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny(nil); err != nil {
		t.Fatalf("SetDeny(nil): %v", err)
	}
	pol.Resolver = fixedResolver(map[string]string{"www.example.com": "93.184.216.34"})
	if _, err := pol.ResolveAndCheck(context.Background(), "www.example.com"); err != nil {
		t.Fatalf("allowed host denied with no block rules: %v", err)
	}
}

// TestSetDenyRejectsInvalidRules keeps the fail-closed path honest: a rule that
// cannot be parsed must be an error, not a silently dropped block.
func TestSetDenyRejectsInvalidRules(t *testing.T) {
	cases := []DenyRule{
		{Kind: "exact_url", Pattern: "https://example.com/admin"},
		{Kind: "cidr", Pattern: "not-a-cidr"},
		{Kind: "exact_ip", Pattern: "not-an-ip"},
		{Kind: "exact_domain", Pattern: ""},
		{Kind: "exact_domain", Pattern: "   "},
		{Kind: "", Pattern: "example.com"},
		{Kind: strings.Repeat("x", MaxDenyKindBytes+1), Pattern: "example.com"},
	}
	for _, tc := range cases {
		pol, err := NewEgressPolicy("task-802", nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{tc}); err == nil {
			t.Errorf("SetDeny(%+v) = nil, want an error", tc)
		}
	}
}

// TestScopeFingerprintIncludesDenyRules is the regression for the stale-proxy
// case: saving a block rule while a worker exists must change the fingerprint,
// otherwise ensureTask keeps the old proxy and the rule silently does nothing.
func TestScopeFingerprintIncludesDenyRules(t *testing.T) {
	without := scopeFingerprint([]string{"example.com"}, []string{"203.0.113.0/24"}, nil)
	with := scopeFingerprint([]string{"example.com"}, []string{"203.0.113.0/24"}, []DenyRule{
		{Kind: "exact_domain", Pattern: "admin.example.com"},
	})
	if without == with {
		t.Fatal("scopeFingerprint ignored the deny rules")
	}
	a := scopeFingerprint(nil, nil, []DenyRule{
		{Kind: "domain_suffix", Pattern: "b.example"},
		{Kind: "exact_domain", Pattern: "a.example"},
	})
	b := scopeFingerprint(nil, nil, []DenyRule{
		{Kind: "exact_domain", Pattern: "a.example"},
		{Kind: "domain_suffix", Pattern: "b.example"},
	})
	if a != b {
		t.Fatalf("scopeFingerprint is order-dependent: %q != %q", a, b)
	}
}

// TestDenyDomainCanonicalizesIDNA keeps both sides of the comparison on the
// same spelling: the intercept layer stores punycode, while a URL or rule may
// arrive in Unicode or vice versa.
func TestDenyDomainCanonicalizesIDNA(t *testing.T) {
	for _, tc := range []struct {
		rule string
		url  string
	}{
		{"bücher.example", "https://xn--bcher-kva.example/"},
		{"xn--bcher-kva.example", "https://bücher.example/"},
	} {
		pol, err := NewEgressPolicy("idna", []string{"example"}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := pol.SetDeny([]DenyRule{{Kind: "exact_domain", Pattern: tc.rule}}); err != nil {
			t.Fatalf("SetDeny(%q): %v", tc.rule, err)
		}
		if err := pol.CheckURL(context.Background(), tc.url); err == nil {
			t.Errorf("CheckURL(%q) allowed with deny rule %q", tc.url, tc.rule)
		}
	}
}

// TestDenyAddrDropsZone makes a zoned IPv6 literal and a bare one compare
// equal: the zone names an interface, not a different host.
func TestDenyAddrDropsZone(t *testing.T) {
	pol, err := NewEgressPolicy("zone", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny([]DenyRule{{Kind: "exact_ip", Pattern: "fe80::1%eth0"}}); err != nil {
		t.Fatalf("SetDeny: %v", err)
	}
	for _, raw := range []string{"fe80::1", "fe80::1%lo0"} {
		if _, hit := pol.deniedAddr(netip.MustParseAddr(raw)); !hit {
			t.Errorf("deniedAddr(%s) missed the exact_ip rule", raw)
		}
	}
}
