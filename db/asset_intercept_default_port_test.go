package db

import "testing"

// Stored URLs drop an explicit default port, so an exact-URL rule that spells
// the port out must still match the canonical row, and a rule without the port
// must still match a legacy row that kept it.
func TestAssetInterceptExactURLMatchesDefaultPortSpellings(t *testing.T) {
	cases := []struct {
		name     string
		assetURL string
		pattern  string
	}{
		{"https rule with :443, canonical row", "https://h.example/login", "https://h.example:443/login"},
		{"http rule with :80, canonical row", "http://h.example/", "http://h.example:80/"},
		{"portless rule, legacy :443 row", "https://h.example:443/login", "https://h.example/login"},
		{"IPv6 rule with :443, canonical row", "https://[2001:db8::1]/x", "https://[2001:db8::1]:443/x"},
	}
	for _, c := range cases {
		a := &Asset{URL: c.assetURL}
		domains, ips, urls := a.interceptCandidates()
		block := []AssetInterceptRule{rule("exact_url", c.pattern, true)}
		if d := EvaluateAssetGate(block, nil, domains, ips, urls); d.Allowed {
			t.Errorf("%s: block rule %q did not intercept %q", c.name, c.pattern, c.assetURL)
		}
		allow := []AssetInterceptRule{rule("exact_url", c.pattern, true)}
		if d := EvaluateAssetGate(nil, allow, domains, ips, urls); !d.Allowed {
			t.Errorf("%s: allow rule %q rejected %q", c.name, c.pattern, c.assetURL)
		}
	}
	// Legacy credential-bearing row: both rule spellings match.
	for _, pat := range []string{"https://h.example/login", "https://h.example:443/login"} {
		a := &Asset{URL: "https://u:p@h.example:443/login"}
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate([]AssetInterceptRule{rule("exact_url", pat, true)}, nil, domains, ips, urls); d.Allowed {
			t.Errorf("legacy userinfo row: block rule %q did not intercept", pat)
		}
	}
	// The raw insert gate uses the same matcher: a submitted URL with the
	// port matches a portless rule and vice versa.
	if _, _, ok := MatchAssetInterceptRules([]AssetInterceptRule{rule("exact_url", "https://h.example:443/login", true)}, nil, nil, []string{"https://h.example/login"}); !ok {
		t.Error("submitted portless URL did not match the :443 exact rule")
	}
	// Fuzzy rules still see only the stored URL: ":443" is not synthesized.
	{
		a := &Asset{URL: "https://h.example/login"}
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(nil, []AssetInterceptRule{rule("fuzzy_url", ":443", true)}, domains, ips, urls); d.Allowed {
			t.Error("fuzzy_url allow rule \":443\" admitted a portless URL")
		}
	}
	// A non-default port is a different service and must not match.
	a := &Asset{URL: "https://h.example/login"}
	domains, ips, urls := a.interceptCandidates()
	if d := EvaluateAssetGate([]AssetInterceptRule{rule("exact_url", "https://h.example:8443/login", true)}, nil, domains, ips, urls); !d.Allowed {
		t.Error("rule for :8443 intercepted the :443 service")
	}
}
