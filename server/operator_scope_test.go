package server

import (
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Operator-configured allow rules seed approved scope only as wide as the
// rule itself matches: exact hosts stay exact, suffixes stay suffixes, CIDRs
// keep their prefix, and URL/fuzzy rules seed no host grant at all.
func TestOperatorConfigScopeTargetsPreservesMatchKind(t *testing.T) {
	rules := []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: "api.example.com"},
		{Enabled: true, Action: "allow", Kind: "domain_suffix", Pattern: "*.example.org"},
		{Enabled: true, Action: "allow", Kind: "cidr", Pattern: "198.51.100.0/24"},
		{Enabled: true, Action: "allow", Kind: "exact_ip", Pattern: "203.0.113.7"},
		{Enabled: true, Action: "allow", Kind: "exact_url", Pattern: "https://api.example.net/login"},
		{Enabled: true, Action: "allow", Kind: "fuzzy_domain", Pattern: "example"},
		{Enabled: true, Action: "allow", Kind: "fuzzy_url", Pattern: "example.net/login"},
		{Enabled: true, Action: "allow", Kind: "fuzzy_ip", Pattern: "203.0.113"},
		{Enabled: false, Action: "allow", Kind: "exact_domain", Pattern: "disabled.example.com"},
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: "blocked.example.com"},
	}
	creds := []taskCredentialReq{{Domain: "login.example.com"}}
	want := [][2]string{
		{"exact_host", "api.example.com"},
		{"root_domain", "example.org"},
		{"cidr", "198.51.100.0/24"},
		{"ip", "203.0.113.7"},
		{"exact_host", "login.example.com"},
	}
	if got := operatorConfigScopeTargets(rules, creds); !reflect.DeepEqual(got, want) {
		t.Fatalf("operatorConfigScopeTargets = %v, want %v", got, want)
	}
}
