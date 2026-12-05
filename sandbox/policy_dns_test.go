package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// tableResolver answers from a table; a name it does not know fails as a
// lookup error would.
func tableResolver(answers map[string][]string) func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		ips, ok := answers[host]
		if !ok {
			return nil, errors.New("lookup " + host + ": no such host")
		}
		out := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			out = append(out, netip.MustParseAddr(ip))
		}
		return out, nil
	}
}

func dnsPolicy(t *testing.T, cidrs []string, answers map[string][]string) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, cidrs, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = tableResolver(answers)
	return p
}

// A name in scope whose lookup fails, or answers nothing, is refused: CheckURL
// cannot tell where the connection would go.
func TestCheckURLDeniesOnDNSError(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{"empty.allowed.example": {}})
	for _, u := range []string{"http://nxdomain.allowed.example/", "https://empty.allowed.example/x"} {
		err := p.CheckURL(context.Background(), u)
		if err == nil || !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want a denial", u, err)
		}
	}
}

// A name answering a public address next to the metadata address (or a private
// one) is refused whatever the order of the answers: the client or a proxy may
// connect to any of them.
func TestCheckURLDeniesDualAWithMetadata(t *testing.T) {
	p := dnsPolicy(t, nil, map[string][]string{
		"imds-first.allowed.example":   {"169.254.169.254", "93.184.216.34"},
		"public-first.allowed.example": {"93.184.216.34", "169.254.169.254"},
		"private.allowed.example":      {"93.184.216.34", "10.0.0.7"},
		"v6-imds.allowed.example":      {"93.184.216.34", "fd00:ec2::254"},
	})
	for _, host := range []string{"imds-first", "public-first", "private", "v6-imds"} {
		u := "http://" + host + ".allowed.example/latest/meta-data/"
		err := p.CheckURL(context.Background(), u)
		if err == nil || !strings.Contains(err.Error(), "egress denied") {
			t.Fatalf("CheckURL(%s) = %v, want a denial", u, err)
		}
	}
}

// Every answer allowed: public addresses, or an address listed in the scope
// CIDRs next to a public one, still pass.
func TestCheckURLAllowsWhenEveryAnswerAllowed(t *testing.T) {
	p := dnsPolicy(t, []string{"10.0.0.0/24"}, map[string][]string{
		"public.allowed.example": {"93.184.216.34", "93.184.216.35"},
		"scoped.allowed.example": {"10.0.0.7", "93.184.216.34"},
	})
	for _, u := range []string{"http://public.allowed.example/", "http://scoped.allowed.example/"} {
		if err := p.CheckURL(context.Background(), u); err != nil {
			t.Fatalf("CheckURL(%s) = %v, want allowed", u, err)
		}
	}
}

// A policy without its own Resolver takes the one the context carries.
func TestResolverFromContext(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithResolver(context.Background(), tableResolver(map[string][]string{"ok.allowed.example": {"93.184.216.34"}}))
	if ip, err := p.ResolveAndCheck(ctx, "ok.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ResolveAndCheck = %v, %v; want the context resolver's answer", ip, err)
	}
}

// An empty answer with no lookup error is refused, and the denial says the name
// returned no addresses instead of printing a nil error. A real lookup error is
// still reported with its cause.
func TestCheckURLDNSDenialMessage(t *testing.T) {
	p, err := NewEgressPolicy("dns-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithResolver(context.Background(), tableResolver(map[string][]string{"empty.allowed.example": {}}))

	err = p.CheckURL(ctx, "http://empty.allowed.example/")
	if err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("CheckURL(empty answer) = %v, want a denial", err)
	}
	if strings.Contains(err.Error(), "<nil>") {
		t.Fatalf("CheckURL(empty answer) error = %q, must not print a nil error", err)
	}

	err = p.CheckURL(ctx, "http://nxdomain.allowed.example/")
	if err == nil || !strings.Contains(err.Error(), "egress denied") {
		t.Fatalf("CheckURL(lookup error) = %v, want a denial", err)
	}
	if !strings.Contains(err.Error(), "lookup nxdomain.allowed.example: no such host") {
		t.Fatalf("CheckURL(lookup error) error = %q, want the underlying lookup error", err)
	}
}

// A declared literal must not override main's Kubernetes/metadata deny prefixes.
func TestHostInScopePreservesNeverPrefixes(t *testing.T) {
	p, err := NewEgressPolicy("task", []string{"owned.invalid"}, []string{"0.0.0.0/0"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.Never = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	p.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.1.2.3")}, nil
	}
	if p.HostInScope("10.1.2.3") {
		t.Fatal("declaration allowed a Never prefix")
	}
	if !p.HostInScope("198.51.100.1") {
		t.Fatal("ordinary approved IP lost")
	}
	for _, host := range []string{"10.1.2.3", "owned.invalid"} {
		if _, err := p.ResolveAndCheck(t.Context(), host); err == nil {
			t.Fatalf("dial allowed %s", host)
		}
		if err := p.CheckURL(t.Context(), "http://"+host+"/"); err == nil {
			t.Fatalf("URL allowed %s", host)
		}
	}
}
