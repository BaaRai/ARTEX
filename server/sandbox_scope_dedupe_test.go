package server

import (
	"slices"
	"testing"
)

// A narrower domain or CIDR adds no egress once a wider one is allowed, so the
// allowlist keeps only the widest entries (the DB rows stay for audit) (G4).
func TestScopeContainmentDedupe(t *testing.T) {
	domains := dedupeDomainsByContainment([]string{"api.example.com", "example.com", "other.test", "deep.api.example.com"})
	if want := []string{"example.com", "other.test"}; !slices.Equal(domains, want) {
		t.Fatalf("domains = %v, want %v", domains, want)
	}
	cidrs := dedupeCIDRsByContainment([]string{"10.1.2.0/24", "10.0.0.0/8", "192.168.1.0/24", "192.168.0.0/16", "10.0.0.1/8"})
	if want := []string{"10.0.0.0/8", "192.168.0.0/16"}; !slices.Equal(cidrs, want) {
		t.Fatalf("cidrs = %v, want %v", cidrs, want)
	}
	// Unparseable entries are kept: the policy validator reports them.
	if got := dedupeCIDRsByContainment([]string{"not-a-cidr"}); !slices.Equal(got, []string{"not-a-cidr"}) {
		t.Fatalf("invalid cidr dropped: %v", got)
	}
}
