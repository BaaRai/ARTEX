package intercept

import (
	"testing"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/idna"
)

// The target side (NormalizeTarget) and the rule side
// (db.CanonicalInterceptDomain) map names with the same IDNA profile: same
// output and same refusals, underscores included.
func TestHostProfileMatchesRuleProfile(t *testing.T) {
	names := []string{
		"example.com", "Example.COM", "bücher.example", "BÜCHER.example",
		"xn--bcher-kva.example", "XN--BCHER-KVA.example", "ｅｘａｍｐｌｅ.com",
		"faß.de", "例え.テスト", "_dmarc.example.com", "my_host.internal",
		"_bücher.example.com", "xn--_bcher-4ya.example.com", "xn--zz.example.com",
		"-a.example.com", "ab--c.example.com", "a‍b.com",
	}
	for _, n := range names {
		got, gotErr := hostProfile.ToASCII(n)
		want, wantErr := idna.Lookup.ToASCII(n)
		if got != want || (gotErr == nil) != (wantErr == nil) {
			t.Errorf("%q: target profile %q (err %v), rule profile %q (err %v)", n, got, gotErr, want, wantErr)
		}
	}
}

// A rule stored in any spelling of a valid name blocks the target written in
// any other spelling of it.
func TestRuleAndTargetSpellingsMeet(t *testing.T) {
	groups := [][]string{
		{"example.com", "EXAMPLE.com.", "ｅｘａｍｐｌｅ.com"},
		{"bücher.example", "BÜCHER.example", "xn--bcher-kva.example", "XN--BCHER-KVA.EXAMPLE."},
		{"_dmarc.example.com", "_DMARC.Example.com."},
	}
	for _, g := range groups {
		for _, ruleSpelling := range g {
			rules := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: db.CanonicalInterceptDomain(ruleSpelling)}}
			for _, targetSpelling := range g {
				tg, ok := NormalizeTarget("https://" + targetSpelling + "/")
				if !ok || tg.Kind != TargetDomain {
					t.Fatalf("NormalizeTarget(%q) = %+v, %v", targetSpelling, tg, ok)
				}
				if _, hit := blockRule(rules, &checkedTarget{Target: tg}); !hit {
					t.Errorf("rule %q (stored %q) misses target %q (normalised %q)", ruleSpelling, rules[0].Pattern, targetSpelling, tg.Host)
				}
			}
		}
	}
}
