package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func TestEgressDenialsAndGrantedPortScope(t *testing.T) {
	t.Parallel()

	grants := []db.ScopeEgress{
		{Kind: "cidr", Value: "10.0.0.2/32", Port: 19321},
		{Kind: "exact_host", Value: "api.example.com", Port: 8443},
	}

	// Exact port matches; other port or portless check does NOT match a port-restricted grant.
	if !egressGrantedPort("10.0.0.2", 19321, grants) {
		t.Fatal("10.0.0.2:19321 should be marked granted")
	}
	if egressGrantedPort("10.0.0.2", 18431, grants) {
		t.Fatal("10.0.0.2:18431 must NOT be marked granted by port-19321 grant")
	}
	if !egressGrantedPort("api.example.com", 8443, grants) {
		t.Fatal("api.example.com:8443 should be marked granted")
	}
	if egressGrantedPort("api.example.com", 443, grants) {
		t.Fatal("api.example.com:443 must NOT be marked granted by port-8443 grant")
	}

	// egressDenials must include deny_port decisions and track approval per port.
	entries := []sandbox.EgressLogEntry{
		{TS: "2026-12-29T10:00:00Z", Host: "10.0.0.2", Port: 18431, Decision: sandbox.EgressDecisionDenyPort},
		{TS: "2026-12-29T10:00:01Z", Host: "api.example.com", Port: 443, Decision: sandbox.EgressDecisionDenyPort},
	}
	denials := egressDenials(entries, grants)
	if len(denials) != 2 {
		t.Fatalf("egressDenials = %+v, want 2 port denials", denials)
	}
	for _, d := range denials {
		if d.Approved {
			t.Errorf("port-mismatched denial %+v must NOT be marked Approved", d)
		}
	}
}

func TestWirePortSplittersAndScopeApprovalTarget(t *testing.T) {
	t.Parallel()

	if h, p := splitWireDomainPort("=api.example.com:8443"); h != "=api.example.com" || p != 8443 {
		t.Errorf("splitWireDomainPort exact = (%q, %d)", h, p)
	}
	if h, p := splitWireDomainPort("example.com"); h != "example.com" || p != 0 {
		t.Errorf("splitWireDomainPort bare = (%q, %d)", h, p)
	}
	if c, p := splitWireCIDRPort("10.0.0.2/32:19321"); c != "10.0.0.2/32" || p != 19321 {
		t.Errorf("splitWireCIDRPort v4 = (%q, %d)", c, p)
	}
	if c, p := splitWireCIDRPort("[2001:db8::1]/128:8443"); c != "2001:db8::1/128" || p != 8443 {
		t.Errorf("splitWireCIDRPort v6 = (%q, %d)", c, p)
	}
	if c, p := splitWireCIDRPort("2001:db8::1/128"); c != "2001:db8::1/128" || p != 0 {
		t.Errorf("splitWireCIDRPort v6 bare = (%q, %d)", c, p)
	}

	if !hostCoveredByScopeDomains("api.example.com", []string{"example.com:8443"}) {
		t.Error("hostCoveredByScopeDomains should match domain suffix ignoring :port")
	}
	if !hostCoveredByScopeDomains("api.example.com", []string{"=api.example.com:8443"}) {
		t.Error("hostCoveredByScopeDomains should match exact host ignoring :port")
	}

	if got := scopeApprovalTarget(db.TaskScope{Kind: "ip", Net: "10.0.0.2/32", Port: 19321}); got != "10.0.0.2/32:19321" {
		t.Errorf("scopeApprovalTarget ip:port = %q", got)
	}
	if got := scopeApprovalTarget(db.TaskScope{Kind: "subdomain", Domain: "api.example.com", Port: 8443}); got != "api.example.com:8443" {
		t.Errorf("scopeApprovalTarget domain:port = %q", got)
	}
}
