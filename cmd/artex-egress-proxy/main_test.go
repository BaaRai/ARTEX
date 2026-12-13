package main

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

// envInt honours only a positive integer; empty, unparseable or
// non-positive values fall back to the default (main's current contract).
func TestEnvInt(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		def, want   int
	}{
		{"unset-empty", "", 3128, 3128},
		{"valid", "8080", 3128, 8080},
		{"surrounding-space", " 8080 ", 3128, 8080},
		{"zero", "0", 3128, 3128},
		{"negative", "-5", 3128, 3128},
		{"not-a-number", "abc", 3128, 3128},
		{"decimal", "80.5", 3128, 3128},
		{"overflow", "99999999999999999999", 1080, 1080},
		{"one", "1", 1080, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ARTEX_PROXY_PORT", tc.value)
			if got := envInt("ARTEX_PROXY_PORT", tc.def); got != tc.want {
				t.Fatalf("envInt(%q, %d) = %d, want %d", tc.value, tc.def, got, tc.want)
			}
		})
	}
}

// parseNeverCIDRs masks host bits, skips empty CSV items, and rejects any
// invalid entry by name rather than silently ignoring it (fatal in main).
func TestParseNeverCIDRs(t *testing.T) {
	got, err := parseNeverCIDRs("10.9.8.7/8, 192.168.1.77/24 ,2001:db8::1/32,")
	if err != nil {
		t.Fatal(err)
	}
	var strs []string
	for _, p := range got {
		strs = append(strs, p.String())
	}
	want := []string{"10.0.0.0/8", "192.168.1.0/24", "2001:db8::/32"}
	if strings.Join(strs, ",") != strings.Join(want, ",") {
		t.Fatalf("parseNeverCIDRs = %v, want %v", strs, want)
	}

	for _, raw := range []string{"", "  ", ", ,"} {
		got, err := parseNeverCIDRs(raw)
		if err != nil || len(got) != 0 {
			t.Fatalf("parseNeverCIDRs(%q) = %v, %v; want empty, nil", raw, got, err)
		}
	}

	for _, raw := range []string{
		"bogus",
		"10.0.0.0/33",
		"999.0.0.0/8",
		"10.0.0.1", // no /bits: ParsePrefix requires a prefix
		"10.0.0.0/8,bogus",
		"bogus,10.0.0.0/8",
	} {
		got, err := parseNeverCIDRs(raw)
		if err == nil {
			t.Fatalf("parseNeverCIDRs(%q) = %v, want error", raw, got)
		}
		if got != nil {
			t.Fatalf("parseNeverCIDRs(%q) returned %v with its error; want nil", raw, got)
		}
		if !strings.Contains(err.Error(), "ARTEX_NEVER_CIDRS") {
			t.Fatalf("parseNeverCIDRs(%q) error %q does not name ARTEX_NEVER_CIDRS", raw, err)
		}
	}
	if _, err := parseNeverCIDRs("10.0.0.0/8,bogus"); err == nil || !strings.Contains(err.Error(), `"bogus"`) {
		t.Fatalf("error should quote the bad entry, got %v", err)
	}
}

// parseDenyRules: empty means no rules; malformed JSON (or a JSON object
// instead of an array) is an error, so main fails closed.
func TestParseDenyRules(t *testing.T) {
	for _, raw := range []string{"", "  ", "null", "[]"} {
		got, err := parseDenyRules(raw)
		if err != nil || len(got) != 0 {
			t.Fatalf("parseDenyRules(%q) = %v, %v; want empty, nil", raw, got, err)
		}
	}

	got, err := parseDenyRules(`[{"kind":"cidr","pattern":"203.0.113.0/24"},{"kind":"exact_domain","pattern":"evil.example"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != (sandbox.DenyRule{Kind: "cidr", Pattern: "203.0.113.0/24"}) ||
		got[1] != (sandbox.DenyRule{Kind: "exact_domain", Pattern: "evil.example"}) {
		t.Fatalf("parseDenyRules valid = %+v", got)
	}

	for _, raw := range []string{"{nope", `{"kind":"cidr"}`, `[{"kind":1}]`, `not json`} {
		if got, err := parseDenyRules(raw); err == nil {
			t.Fatalf("parseDenyRules(%q) = %v, want error", raw, got)
		} else if !strings.Contains(err.Error(), "ARTEX_DENY_RULES") {
			t.Fatalf("parseDenyRules(%q) error %q does not name ARTEX_DENY_RULES", raw, err)
		}
	}
}

func TestEgressLogPath(t *testing.T) {
	for _, tc := range []struct{ taskID, explicit, want string }{
		{"t1", "/audit/egress.jsonl", "/audit/egress.jsonl"},
		{"t1", "  /audit/egress.jsonl  ", "/audit/egress.jsonl"},
		{"t1", "", "/app/data/tasks/t1/egress.jsonl"},
		{"t1", "   ", "/app/data/tasks/t1/egress.jsonl"},
		{"", "", ""},
		{"", "  ", ""},
		{"", "/x.jsonl", "/x.jsonl"},
	} {
		if got := egressLogPath(tc.taskID, tc.explicit); got != tc.want {
			t.Errorf("egressLogPath(%q, %q) = %q, want %q", tc.taskID, tc.explicit, got, tc.want)
		}
	}
}

// The parsed NEVER list must win over a covering scope CIDR, and parsed
// deny rules must narrow scope the same way (the proxy's fail-closed core).
func TestNeverAndDenyNarrowScope(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("t1", nil, []string{"10.0.0.0/8", "203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	never, err := parseNeverCIDRs("10.1.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = append(pol.Never, never...)
	if pol.HostInScope("10.1.2.3") {
		t.Fatal("10.1.2.3 is in NEVER 10.1.0.0/16; scope 10.0.0.0/8 must not open it")
	}
	if !pol.HostInScope("10.2.0.1") {
		t.Fatal("10.2.0.1 is in scope and not in NEVER; want in scope")
	}
	if !pol.HostInScope("203.0.113.9") {
		t.Fatal("203.0.113.9 is in scope; want in scope")
	}
	if pol.HostInScope("198.51.100.1") {
		t.Fatal("198.51.100.1 is out of scope; want denied")
	}

	deny, err := parseDenyRules(`[{"kind":"cidr","pattern":"203.0.113.0/24"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if err := pol.SetDeny(deny); err != nil {
		t.Fatal(err)
	}
	if pol.HostInScope("203.0.113.9") {
		t.Fatal("203.0.113.9 is deny-listed; the deny rule must win over scope")
	}
}

// Scope CIDRs go through sandbox.NewEgressPolicy: a bad CIDR/IP is an
// error (fatal in main), an empty entry is skipped, domains are
// lower-cased and stripped of "*."/"." prefixes and a trailing dot.
func TestScopePolicyParsing(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("t1",
		[]string{"*.Example.COM.", ".sub.example.org", ""},
		[]string{"203.0.113.9/32", "198.51.100.7", " ", "2001:db8::1"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pol.Domains) != 2 || pol.Domains[0] != "example.com" || pol.Domains[1] != "sub.example.org" {
		t.Fatalf("Domains = %v", pol.Domains)
	}
	if len(pol.CIDRs) != 3 {
		t.Fatalf("CIDRs = %v, want 3 (empty entries skipped)", pol.CIDRs)
	}
	for _, bad := range []string{"bogus", "10.0.0.0/33", "999.0.0.1"} {
		if _, err := sandbox.NewEgressPolicy("t1", nil, []string{bad}, nil); err == nil {
			t.Fatalf("NewEgressPolicy scope %q: want error", bad)
		}
	}
}
