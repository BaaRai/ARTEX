package sandbox

import (
	"net/netip"
	"testing"
)

// The sentinel must survive request validation. Scope entries are filtered
// through canonScopeDomain/canonScopeCIDR before the runner sees them, so a
// sentinel that the validators dropped would silently produce an empty
// allowlist -- autonomous mode would look armed but still 403 everything.
func TestScopeSentinelSurvivesValidation(t *testing.T) {
	req := ExecRequest{Argv: []string{"true"}}
	req.ScopeDomains = []string{ScopeSentinel, "example.com"}
	req.ScopeCIDRs = []string{ScopeSentinel, "10.0.0.0/8"}

	if err := ValidateExecRequest(&req); err != nil {
		t.Fatalf("validate: %v", err)
	}
	hasD, hasC := false, false
	for _, d := range req.ScopeDomains {
		if d == ScopeSentinel {
			hasD = true
		}
	}
	for _, c := range req.ScopeCIDRs {
		if c == ScopeSentinel {
			hasC = true
		}
	}
	if !hasD {
		t.Fatalf("domain sentinel dropped by validation: %v", req.ScopeDomains)
	}
	if !hasC {
		t.Fatalf("cidr sentinel dropped by validation: %v", req.ScopeCIDRs)
	}
	if len(req.droppedScope) != 0 {
		t.Fatalf("sentinel reported as dropped: %v", req.droppedScope)
	}
}

// A sentinel arriving from the panel must build a policy that still refuses
// private space, i.e. validation must not normalise it into something wider.
func TestSentinelPolicyAfterValidationStillBlocksPrivate(t *testing.T) {
	req := ExecRequest{Argv: []string{"true"}}
	req.ScopeDomains = []string{ScopeSentinel}
	req.ScopeCIDRs = []string{ScopeSentinel}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatalf("validate: %v", err)
	}
	p, err := NewEgressPolicy("2", req.ScopeDomains, req.ScopeCIDRs, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	if !p.AllowAllDomain || !p.AllowAllCIDR {
		t.Fatal("validated sentinel did not arm allow-all")
	}
	if p.ipInScopeCIDR(netip.MustParseAddr("169.254.169.254")) || p.ipInScopeCIDR(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("metadata/loopback reachable after validation")
	}
}
