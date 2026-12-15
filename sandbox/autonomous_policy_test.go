package sandbox

import (
	"net/netip"
	"testing"
)

// The exact contract autonomous mode must keep: any public target is admitted,
// and no private/link-local/metadata address becomes reachable through the
// literal-IP path (which never consults the DNS-time denylist).
func TestAutonomousSentinelsWidenButNeverExposePrivateSpace(t *testing.T) {
	p, err := NewEgressPolicy("t", []string{"*"}, []string{"*"}, nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if !p.AllowAllDomain || !p.AllowAllCIDR {
		t.Fatalf("sentinels not honoured: domain=%v cidr=%v", p.AllowAllDomain, p.AllowAllCIDR)
	}

	// A host that is not a literal IP is not resolved here, so domainAllowed
	// alone decides; that is what makes an arbitrary engagement target usable.
	if !p.domainAllowed("example.com") || !p.domainAllowed("deep.sub.example.net") {
		t.Fatal("allow-all domain did not admit a public name")
	}

	for _, ok := range []string{"93.184.216.34", "1.1.1.1", "45.79.124.194"} {
		addr := netip.MustParseAddr(ok)
		if !p.ipInScopeCIDR(addr) {
			t.Fatalf("public IP %s was denied", ok)
		}
	}
	for _, bad := range []string{"127.0.0.1", "10.0.0.5", "172.21.0.5", "192.168.65.254", "169.254.169.254", "::1"} {
		addr := netip.MustParseAddr(bad)
		if p.ipInScopeCIDR(addr) {
			t.Fatalf("private/metadata IP %s was admitted by autonomous mode", bad)
		}
	}
}

// Without the sentinel, behaviour must be byte-for-byte the old deny-by-default.
func TestNoSentinelStillDeniesEverything(t *testing.T) {
	p, err := NewEgressPolicy("t", nil, nil, nil)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if p.AllowAllDomain || p.AllowAllCIDR {
		t.Fatal("empty scope armed allow-all")
	}
	if p.domainAllowed("example.com") {
		t.Fatal("empty scope admitted a domain")
	}
	if p.ipInScopeCIDR(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("empty scope admitted an IP")
	}
}

// A literal "*" host must not be treated as a real domain name.
func TestSentinelIsNotAMatchableSuffix(t *testing.T) {
	p, _ := NewEgressPolicy("t", []string{"*"}, nil, nil)
	if len(p.Domains) != 0 {
		t.Fatalf("sentinel leaked into suffix list: %v", p.Domains)
	}
}
