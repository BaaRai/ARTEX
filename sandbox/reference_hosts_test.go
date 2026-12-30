package sandbox

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestCanonicalReferenceHost(t *testing.T) {
	valid := map[string]string{
		"GitHub.com":                "github.com",
		"github.com.":               "github.com",
		"raw.githubusercontent.com": "raw.githubusercontent.com",
		"crt.sh":                    "crt.sh",
		"bücher.example":            "xn--bcher-kva.example",
		"İ.example":                 "xn--i-9bb.example",
		"i\u0307.example":           "xn--i-9bb.example",
		"a-b.c0.example":            "a-b.c0.example",
		"sub.domain.example.co.uk":  "sub.domain.example.co.uk",
	}
	for in, want := range valid {
		got, err := CanonicalReferenceHost(in)
		if err != nil || got != want {
			t.Errorf("CanonicalReferenceHost(%q) = %q, %v; want %q, nil", in, got, err, want)
		}
	}
	invalid := []string{
		"", " ", "localhost", "LOCALHOST.", "foo.localhost", "foo",
		"*.github.com", ".github.com", "github.com..", "github.com:443",
		"https://github.com", "github.com/path", "github.com?x=1", "github.com#x",
		"user@github.com", "1.2.3.4", "127.0.0.1", "123.456", "2001:db8::1", "[::1]",
		"10.0.0.0/8", "2001:db8::/32", "a..b.com", "-a.com", "a-.com", "foo_bar.com",
		"exa mple.com", "github.com\n", "github.com\x00",
	}
	for _, in := range invalid {
		if got, err := CanonicalReferenceHost(in); err == nil {
			t.Errorf("CanonicalReferenceHost(%q) = %q, want error", in, got)
		}
	}
}

func TestNormalizeReferenceHosts(t *testing.T) {
	got, err := NormalizeReferenceHosts([]string{"GitHub.com", "github.com.", "CRT.sh", "github.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "github.com" || got[1] != "crt.sh" {
		t.Fatalf("normalized = %v, want [github.com crt.sh]", got)
	}
	if _, err := NormalizeReferenceHosts([]string{"github.com", "*.example.com"}); err == nil {
		t.Fatal("wildcard accepted")
	}
	if _, err := NormalizeReferenceHosts([]string{"localhost"}); err == nil {
		t.Fatal("localhost accepted")
	}
	atCap := make([]string, MaxReferenceHosts)
	for i := range atCap {
		atCap[i] = "h" + strings.Repeat("a", i+1) + ".example"
	}
	if got, err := NormalizeReferenceHosts(atCap); err != nil || len(got) != MaxReferenceHosts {
		t.Fatalf("at cap: len=%d err=%v", len(got), err)
	}
	overCap := append(append([]string(nil), atCap...), "extra.example")
	if _, err := NormalizeReferenceHosts(overCap); err == nil {
		t.Fatal("over-cap reference host list accepted")
	}
	empty, err := NormalizeReferenceHosts(nil)
	if err != nil || empty == nil || len(empty) != 0 {
		t.Fatalf("NormalizeReferenceHosts(nil) = %#v, %v; want non-nil empty", empty, err)
	}
}

func TestEgressScopeWithReferenceHosts(t *testing.T) {
	t.Run("no reference hosts leaves scope unchanged", func(t *testing.T) {
		domains := []string{"target.example"}
		eff, applied, note, err := EgressScopeWithReferenceHosts(domains, nil, nil)
		if err != nil || note != "" || len(applied) != 0 || len(eff) != 1 || eff[0] != "target.example" {
			t.Fatalf("eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
		}
	})

	t.Run("no own egress adds nothing", func(t *testing.T) {
		eff, applied, note, err := EgressScopeWithReferenceHosts(nil, nil, []string{"github.com", "crt.sh"})
		if err != nil || len(eff) != 0 || len(applied) != 0 {
			t.Fatalf("eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
		}
		if note == "" || !strings.Contains(note, "no approved egress") {
			t.Fatalf("note = %q, want explanation that the task has no egress of its own", note)
		}
		pol, err := NewEgressPolicy("t", eff, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if pol.HostInScope("github.com") || pol.AllowsDomain("github.com") {
			t.Fatal("reference host opened without task egress")
		}
	})

	t.Run("own domain or CIDR enables exact reference hosts", func(t *testing.T) {
		for _, base := range []struct{ domains, cidrs []string }{
			{[]string{"target.example"}, nil},
			{nil, []string{"198.51.100.0/24"}},
		} {
			eff, applied, note, err := EgressScopeWithReferenceHosts(base.domains, base.cidrs, []string{"GitHub.com", "raw.githubusercontent.com", "reference.gov"})
			if err != nil || note != "" {
				t.Fatalf("eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
			}
			if len(applied) != 3 || applied[0] != "github.com" || applied[1] != "raw.githubusercontent.com" || applied[2] != "reference.gov" {
				t.Fatalf("applied = %v", applied)
			}
			pol, err := NewEgressPolicy("t", eff, base.cidrs, nil)
			if err != nil {
				t.Fatal(err)
			}
			for _, host := range []string{"github.com", "raw.githubusercontent.com"} {
				if !pol.HostInScope(host) || !pol.AllowsDomain(host) {
					t.Errorf("reference host %q not allowed", host)
				}
			}
			for _, host := range []string{"api.github.com", "www.raw.githubusercontent.com", "github.com.evil.example", "evilraw.githubusercontent.com"} {
				if pol.HostInScope(host) || pol.AllowsDomain(host) {
					t.Errorf("reference host widened to %q", host)
				}
			}
			if len(base.domains) == 1 && (!pol.HostInScope("sub.target.example") || !pol.HostInScope("target.example")) {
				t.Error("task scope suffix no longer allows its host and subdomains")
			}
			// Built-in style block rule (.gov/.edu are fuzzy_domain rules) wins.
			if err := pol.SetDeny([]DenyRule{{Kind: "fuzzy_domain", Pattern: ".gov"}}); err != nil {
				t.Fatal(err)
			}
			if pol.HostInScope("reference.gov") || pol.AllowsDomain("reference.gov") {
				t.Error("block rule did not win over a reference host")
			}
		}
	})

	t.Run("scope wins when it already covers the reference host", func(t *testing.T) {
		for _, domains := range [][]string{
			{"target.example"},
			{"=api.target.example"},
			{"GitHub.com"},
		} {
			var refs []string
			switch domains[0] {
			case "target.example":
				refs = []string{"api.target.example", "target.example"}
			case "=api.target.example":
				refs = []string{"api.target.example"}
			default:
				refs = []string{"github.com"}
			}
			base := append([]string(nil), domains...)
			eff, applied, note, err := EgressScopeWithReferenceHosts(base, nil, refs)
			if err != nil || note != "" || len(applied) != 0 || len(eff) != len(base) {
				t.Fatalf("domains=%v refs=%v: eff=%v applied=%v note=%q err=%v", domains, refs, eff, applied, note, err)
			}
			for i := range base {
				if eff[i] != base[i] {
					t.Fatalf("base scope mutated: %v -> %v", base, eff)
				}
			}
		}
	})

	t.Run("entry cap overflow leaves the whole list out", func(t *testing.T) {
		domains := make([]string, MaxScopeEntries)
		for i := range domains {
			domains[i] = "d.example"
		}
		eff, applied, note, err := EgressScopeWithReferenceHosts(domains, nil, []string{"github.com"})
		if err != nil || len(applied) != 0 || len(eff) != len(domains) {
			t.Fatalf("eff len=%d applied=%v note=%q err=%v", len(eff), applied, note, err)
		}
		if !strings.Contains(note, "left out") {
			t.Fatalf("note = %q, want a left-out explanation", note)
		}
		domains = domains[:MaxScopeEntries-1]
		eff, applied, _, err = EgressScopeWithReferenceHosts(domains, nil, []string{"github.com"})
		if err != nil || len(applied) != 1 || len(eff) != MaxScopeEntries {
			t.Fatalf("under cap: eff len=%d applied=%v err=%v", len(eff), applied, err)
		}
	})

	t.Run("byte cap overflow leaves the whole list out", func(t *testing.T) {
		entry := strings.Repeat("a", 63) + ".example" // valid, length 71
		n := MaxScopeBytes / (len(entry) + 1)
		domains := make([]string, n)
		for i := range domains {
			domains[i] = entry
		}
		remaining := MaxScopeBytes - n*(len(entry)+1)
		ref := strings.Repeat("a", remaining-3) + ".com"
		if len(ref)+2 <= remaining {
			t.Fatalf("test setup: ref len %d does not overflow remaining %d", len(ref), remaining)
		}
		eff, applied, note, err := EgressScopeWithReferenceHosts(domains, nil, []string{ref})
		if err != nil || len(applied) != 0 || len(eff) != len(domains) {
			t.Fatalf("eff len=%d applied=%v note=%q err=%v", len(eff), applied, note, err)
		}
		if !strings.Contains(note, "left out") {
			t.Fatalf("note = %q, want a left-out explanation", note)
		}
	})

	t.Run("invalid reference list fails", func(t *testing.T) {
		if _, _, _, err := EgressScopeWithReferenceHosts([]string{"target.example"}, nil, []string{"https://github.com"}); err == nil {
			t.Fatal("invalid reference host accepted")
		}
	})
}

func TestEgressScopeWithReferenceHostsMatchesRunnerValidation(t *testing.T) {
	// An entry accepted by the panel's stored scope but dropped by the runner's
	// ValidateExecRequest (canonScopeDomain) must not count as task egress.
	eff, applied, note, err := EgressScopeWithReferenceHosts([]string{"bücher。example"}, nil, []string{"github.com"})
	if err != nil || len(eff) != 0 || len(applied) != 0 || !strings.Contains(note, "no approved egress") {
		t.Fatalf("invalid base scope: eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
	}
	// Invalid CIDRs are dropped the same way; a CIDR-only invalid scope opens nothing.
	eff, applied, note, err = EgressScopeWithReferenceHosts(nil, []string{"not-a-cidr"}, []string{"github.com"})
	if err != nil || len(eff) != 0 || len(applied) != 0 || !strings.Contains(note, "no approved egress") {
		t.Fatalf("invalid CIDR scope: eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
	}

	// 8191 invalid entries + one valid entry fill MaxScopeEntries raw, so the
	// unreduced count would omit references; after runner validation only the
	// valid entry remains and references apply.
	domains := make([]string, 0, MaxScopeEntries)
	domains = append(domains, "target.example")
	for i := 0; i < MaxScopeEntries-1; i++ {
		domains = append(domains, fmt.Sprintf("a..%d.test", i))
	}
	eff, applied, note, err = EgressScopeWithReferenceHosts(domains, nil, []string{"github.com"})
	if err != nil || note != "" || !reflect.DeepEqual(eff, []string{"target.example", "=github.com"}) || !reflect.DeepEqual(applied, []string{"github.com"}) {
		t.Fatalf("filtered cap scope: eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
	}
	// Invalid entries below the cap are dropped before counting/coverage.
	domains = []string{"target.example"}
	for i := 0; i < MaxScopeEntries-2; i++ {
		domains = append(domains, fmt.Sprintf("a..%d.test", i))
	}
	eff, applied, note, err = EgressScopeWithReferenceHosts(domains, nil, []string{"github.com"})
	if err != nil || note != "" || len(applied) != 1 || len(eff) != 2 {
		t.Fatalf("mostly-invalid scope: eff=%v applied=%v note=%q err=%v", eff, applied, note, err)
	}
	// Raw over-cap scope is rejected by ValidateExecRequest before filtering.
	domains = append(domains, "extra.example", "extra2.example")
	if _, _, _, err := EgressScopeWithReferenceHosts(domains, nil, []string{"github.com"}); err == nil {
		t.Fatal("over-cap raw scope was accepted")
	}
}

func TestFilterPrivateScopeCIDRs(t *testing.T) {
	in := []string{"198.51.100.0/24", "10.0.0.0/24", "127.0.0.0/8", "192.168.1.0/24", "203.0.113.7"}
	got := FilterPrivateScopeCIDRs(in)
	want := []string{"198.51.100.0/24", "203.0.113.7"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FilterPrivateScopeCIDRs(%v) = %v, want %v", in, got, want)
	}
	if k := (&KubernetesBackend{}).scopeForCluster(in); !reflect.DeepEqual(k, want) {
		t.Fatalf("kube scopeForCluster = %v, want %v", k, want)
	}
}

func TestUnblockedReferenceHosts(t *testing.T) {
	refs := []string{"github.com", "reference.gov", "crt.sh"}
	deny := []DenyRule{
		{Kind: "fuzzy_domain", Pattern: ".gov"},
		{Kind: "exact_domain", Pattern: "crt.sh"},
	}
	got := UnblockedReferenceHosts(refs, deny)
	if !reflect.DeepEqual(got, []string{"github.com"}) {
		t.Fatalf("UnblockedReferenceHosts = %v, want [github.com]", got)
	}
	if got := UnblockedReferenceHosts(refs, []DenyRule{{Kind: "bogus", Pattern: "x"}}); len(got) != 0 {
		t.Fatalf("malformed deny rule = %v, want none (fail closed)", got)
	}
}

func TestReferenceHostMatchesIsExact(t *testing.T) {
	refs := []string{"github.com", "crt.sh"}
	for _, host := range []string{"github.com", "GitHub.com.", "crt.sh"} {
		if !ReferenceHostMatches(refs, host) {
			t.Errorf("ReferenceHostMatches(%v, %q) = false, want true", refs, host)
		}
	}
	for _, host := range []string{"api.github.com", "github.com.evil.example", "crt.sh.example", "1.2.3.4", "other.example"} {
		if ReferenceHostMatches(refs, host) {
			t.Errorf("ReferenceHostMatches(%v, %q) = true, want false", refs, host)
		}
	}
}

func TestValidateExecRequestReferenceHosts(t *testing.T) {
	req := ExecRequest{
		Argv:           []string{"true"},
		ScopeDomains:   []string{"target.example"},
		ReferenceHosts: []string{"GitHub.com.", "github.com", "crt.sh"},
	}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatal(err)
	}
	if len(req.ScopeDomains) != 1 || req.ScopeDomains[0] != "target.example" {
		t.Fatalf("ScopeDomains = %v, reference hosts must stay separate", req.ScopeDomains)
	}
	if len(req.ReferenceHosts) != 2 || req.ReferenceHosts[0] != "github.com" || req.ReferenceHosts[1] != "crt.sh" {
		t.Fatalf("ReferenceHosts = %v, want [github.com crt.sh]", req.ReferenceHosts)
	}

	for _, bad := range []string{"localhost", "1.2.3.4", "10.0.0.0/8", "*.github.com", "https://github.com", "github.com:443"} {
		r := ExecRequest{Argv: []string{"true"}, ReferenceHosts: []string{bad}}
		if err := ValidateExecRequest(&r); err == nil {
			t.Errorf("ValidateExecRequest accepted reference host %q", bad)
		}
	}
	many := make([]string, MaxReferenceHosts+1)
	for i := range many {
		many[i] = "h" + strings.Repeat("a", i+1) + ".example"
	}
	r := ExecRequest{Argv: []string{"true"}, ReferenceHosts: many}
	if err := ValidateExecRequest(&r); err == nil {
		t.Error("ValidateExecRequest accepted over-cap reference hosts")
	}
}

func TestScopeFingerprintChangesWithReferenceHosts(t *testing.T) {
	baseDomains := []string{"target.example"}
	effA, _, _, err := EgressScopeWithReferenceHosts(baseDomains, nil, []string{"github.com"})
	if err != nil {
		t.Fatal(err)
	}
	effB, _, _, err := EgressScopeWithReferenceHosts(baseDomains, nil, []string{"github.com", "crt.sh"})
	if err != nil {
		t.Fatal(err)
	}
	a := scopeFingerprint(effA, nil, nil)
	b := scopeFingerprint(effB, nil, nil)
	if a == b {
		t.Fatalf("changing reference hosts kept fingerprint %q; proxy would not be recreated", a)
	}
	if a == scopeFingerprint(baseDomains, nil, nil) {
		t.Fatal("reference host did not change the scope fingerprint")
	}
}
