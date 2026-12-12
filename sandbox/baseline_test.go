package sandbox

import (
	"net/netip"
	"os"
	"testing"
)

func TestCanonicalBaselineDomains(t *testing.T) {
	accepted, rejected := CanonicalBaselineDomains(
		" NVD.NIST.GOV , *.github.com, .patchstack.com., wordfence.com,, " +
			"*, example.com/path, bad host, sub.vendor.example",
	)
	want := []string{"nvd.nist.gov", "github.com", "patchstack.com", "wordfence.com", "sub.vendor.example"}
	if len(accepted) != len(want) {
		t.Fatalf("accepted = %v, want %v", accepted, want)
	}
	for i := range want {
		if accepted[i] != want[i] {
			t.Fatalf("accepted[%d] = %q, want %q (full: %v)", i, accepted[i], want[i], accepted)
		}
	}
	// "*" must be rejected: it is the autonomous-mode switch, not a baseline entry.
	// A path and a name with a space are not domains. Blank fields are dropped by
	// ParseCSV before they reach here, so they never appear in rejected.
	for _, bad := range []string{"*", "example.com/path", "bad host"} {
		found := false
		for _, r := range rejected {
			if r == bad {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected %q in rejected, got %v", bad, rejected)
		}
	}
}

func TestCanonicalBaselineRejectsSentinel(t *testing.T) {
	// The whole point: a "*" baseline entry cannot silently disable this control
	// by turning it into allow-all.
	accepted, rejected := CanonicalBaselineDomains("*")
	if len(accepted) != 0 {
		t.Fatalf("a bare '*' was accepted as a baseline domain: %v", accepted)
	}
	if len(rejected) != 1 || rejected[0] != "*" {
		t.Fatalf("rejected = %v, want [\"*\"]", rejected)
	}
}

func TestBaselineDomainsEnvEmptyMeansNoBaseline(t *testing.T) {
	t.Setenv("ARTEX_BASELINE_DOMAINS", "")
	if got := BaselineDomainsEnv(); len(got) != 0 {
		t.Fatalf("empty env produced a baseline: %v", got)
	}
	t.Setenv("ARTEX_BASELINE_DOMAINS", "   ,  ,")
	if got := BaselineDomainsEnv(); len(got) != 0 {
		t.Fatalf("blank env produced a baseline: %v", got)
	}
}

func TestBaselineDomainsEnvReadsVariable(t *testing.T) {
	t.Setenv("ARTEX_BASELINE_DOMAINS", "nvd.nist.gov,api.github.com")
	got := BaselineDomainsEnv()
	if len(got) != 2 || got[0] != "nvd.nist.gov" || got[1] != "api.github.com" {
		t.Fatalf("got %v", got)
	}
}

func TestAddBaselineDomainsSkipsDuplicates(t *testing.T) {
	scope := []string{"capslock.id", "nvd.nist.gov"}
	baseline := []string{"nvd.nist.gov", "api.github.com", ""}
	got := AddBaselineDomains(scope, baseline)
	want := []string{"capslock.id", "nvd.nist.gov", "api.github.com"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	// The input slice must not be mutated by the caller's expectations.
	if len(scope) != 2 {
		t.Fatalf("AddBaselineDomains grew the caller's slice: %v", scope)
	}
}

func TestAddBaselineDomainsNoopWhenEmpty(t *testing.T) {
	scope := []string{"capslock.id"}
	if got := AddBaselineDomains(scope, nil); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

// The baseline is a widening, so it must actually satisfy the policy's
// domainAllowed check — otherwise the feature would be decorative.
func TestBaselineDomainIsAllowedByPolicy(t *testing.T) {
	scope := AddBaselineDomains([]string{"capslock.id"}, []string{"nvd.nist.gov"})
	p, err := NewEgressPolicy("task-baseline", scope, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !p.domainAllowed("services.nvd.nist.gov") {
		t.Fatal("a baseline domain was still denied by the policy")
	}
	if !p.domainAllowed("nvd.nist.gov") {
		t.Fatal("the baseline domain itself was denied")
	}
	// And it must not have widened to anything else.
	if p.domainAllowed("evil.example") {
		t.Fatal("baseline widening admitted an unrelated host")
	}
}

// A baseline entry must not defeat the private/metadata denylist. A domain that
// resolves to loopback is still refused, because the baseline only affects the
// name check, not the address check.
func TestBaselineDoesNotBypassPrivateDenylist(t *testing.T) {
	scope := AddBaselineDomains(nil, []string{"internal.example"})
	if len(scope) != 1 {
		t.Fatalf("scope = %v", scope)
	}
	if !isDefaultDeniedAddr(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("loopback must remain default-denied regardless of the baseline")
	}
}

func TestBaselineEnvNotUsedWhenUnset(t *testing.T) {
	os.Unsetenv("ARTEX_BASELINE_DOMAINS")
	if got := BaselineDomainsEnv(); len(got) != 0 {
		t.Fatalf("unset env produced a baseline: %v", got)
	}
}
