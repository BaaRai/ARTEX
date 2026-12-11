package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestParseTargetURLFollowedByPunctuation(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		{"Assess http://juiceshop:3000, then report.", "http", "juiceshop", 3000},
		{"Assess http://juiceshop:3000.", "http", "juiceshop", 3000},
		{"Scope: http://juiceshop:3000; nothing else", "http", "juiceshop", 3000},
		{"The lab (http://juiceshop:3000) is ours", "http", "juiceshop", 3000},
		{"Test https://app.example.com:8080, only the API", "https", "app.example.com", 8080},
		{"Target is https://example.com.", "https", "example.com", 443},
		{"Start at https://example.com/login?next=/a, then pivot", "https", "example.com", 443},
		{"http://juiceshop:3000", "http", "juiceshop", 3000},
		{"Assess http://juiceshop.", "http", "juiceshop", 80},
		{"Assess http://10.0.0.5.", "http", "10.0.0.5", 80},
		{"Assess http://juiceshop:3000。", "http", "juiceshop", 3000},
		{"Assess “http://juiceshop:3000”", "http", "juiceshop", 3000},
		{"See https://en.wikipedia.org/wiki/Foo_(bar).", "https", "en.wikipedia.org", 443},
		{"(https://en.wikipedia.org/wiki/Foo_(bar))", "https", "en.wikipedia.org", 443},
		{"http://[::1]", "http", "::1", 80},
		{"http://[::1]:8080", "http", "::1", 8080},
		{"Assess http://[fd00::10].", "http", "fd00::10", 80},
		{"[http://[::1]:8080]", "http", "::1", 8080},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
}

func TestParseTargetPicksEarliestTarget(t *testing.T) {
	cases := []struct {
		text   string
		scheme string
		host   string
		port   int
	}{
		// Task 39: the scope domain comes first, a resolver URL later in the goal.
		{"Full pentest of *.thaiairways.co.th. Resolve names with DoH at https://dns.google/resolve.", "https", "thaiairways.co.th", 443},
		{"Target example.com; use https://crt.sh for OSINT", "https", "example.com", 443},
		{"Target 10.0.0.5:8080, check https://example.org later", "http", "10.0.0.5", 8080},
		// A URL first still wins, with its scheme and port.
		{"Assess http://juiceshop:3000 and compare with example.com", "http", "juiceshop", 3000},
		// A file name is not a target.
		{"Read notes.md and report.pdf, then test example.com", "https", "example.com", 443},
	}
	for _, c := range cases {
		scheme, host, port, ok := parseTarget(c.text)
		if !ok || scheme != c.scheme || host != c.host || port != c.port {
			t.Errorf("parseTarget(%q) = %q, %q, %d, %v; want %q, %q, %d, true",
				c.text, scheme, host, port, ok, c.scheme, c.host, c.port)
		}
	}
	if _, h, _, ok := parseTarget("Summarise README.md and config.yml"); ok {
		t.Errorf("file names only: got target %q", h)
	}
}

func TestSeedTargetFromRulesPrefersExactAllowRule(t *testing.T) {
	rules := []db.AssetInterceptRule{
		{ID: 5, Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "www.thaiairways.com"},
		{ID: 2, Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "thaiairways.co.th"},
		{ID: 1, Enabled: false, Action: "allow", Kind: "exact_domain", Pattern: "disabled.example"},
		{ID: 3, Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "blocked.example"},
		{ID: 4, Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "thaiairways.co.th"},
	}
	if got := seedTargetFromRules(rules); got != "https://thaiairways.co.th" {
		t.Fatalf("seedTargetFromRules = %q, want https://thaiairways.co.th", got)
	}
	if got := seedTargetFromRules([]db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "10.0.0.7"}}); got != "10.0.0.7" {
		t.Fatalf("exact_ip: got %q", got)
	}
	if got := seedTargetFromRules([]db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "allow", Kind: "exact_url", Pattern: "http://app.local:8080/login"}}); got != "http://app.local:8080/login" {
		t.Fatalf("exact_url: got %q", got)
	}
	if got := seedTargetFromRules([]db.AssetInterceptRule{{ID: 1, Enabled: true, Action: "allow", Kind: "cidr", Pattern: "10.0.0.0/24"}}); got != "" {
		t.Fatalf("cidr must not seed: got %q", got)
	}
}
