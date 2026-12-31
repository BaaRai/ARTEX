package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnfeed"
)

func TestSplitServerHeader(t *testing.T) {
	cases := []struct {
		header      string
		wantProduct string
		wantVersion string
	}{
		{"nginx/1.20.1", "nginx", "1.20.1"},
		{"Apache/2.4.49 (Unix)", "Apache", "2.4.49"},
		{"Microsoft-IIS/10.0", "Microsoft-IIS", "10.0"},
		{"cloudflare", "cloudflare", ""},
		{"", "", ""},
		{"nginx/", "nginx", ""},
		{"  Jetty(9.4.z-SNAPSHOT)  ", "Jetty(9.4.z-SNAPSHOT)", ""},
	}
	for _, tc := range cases {
		product, version := splitServerHeader(tc.header)
		if product != tc.wantProduct || version != tc.wantVersion {
			t.Errorf("splitServerHeader(%q) = %q,%q; want %q,%q",
				tc.header, product, version, tc.wantProduct, tc.wantVersion)
		}
	}
}

func TestNormalizeFeedName(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"  Apache ", "apache"},
		{"nginx", "nginx"},
		{"", ""},
		{"   ", ""},
	}
	for _, tc := range cases {
		if got := normalizeFeedName(tc.in); got != tc.want {
			t.Errorf("normalizeFeedName(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestFeedString(t *testing.T) {
	if got := feedString("  nginx  "); got != "nginx" {
		t.Errorf("feedString(string) = %q, want nginx", got)
	}
	// A jsonb number, bool or null decodes to a non-string and must not panic
	// or stringify.
	for _, value := range []any{22, true, nil, float64(1.5), []any{"x"}} {
		if got := feedString(value); got != "" {
			t.Errorf("feedString(%#v) = %q, want empty", value, got)
		}
	}
}

func TestMatchAdvisoryToAsset(t *testing.T) {
	names := map[string]string{
		"apache":  "keyword",
		"jquery":  "technology",
		"fortios": "keyword",
	}

	cases := []struct {
		name      string
		advisory  db.CVEAdvisory
		wantKind  string
		wantMatch bool
	}{
		{
			name:      "matches on product regardless of case",
			advisory:  db.CVEAdvisory{Vendor: "Apache", Product: "HTTP Server"},
			wantKind:  "keyword",
			wantMatch: true,
		},
		{
			name:      "matches on vendor when product is absent",
			advisory:  db.CVEAdvisory{Vendor: "Fortinet", Product: ""},
			wantKind:  "",
			wantMatch: false,
		},
		{
			name:      "matches on the product name itself",
			advisory:  db.CVEAdvisory{Vendor: "Fortinet", Product: "FortiOS"},
			wantKind:  "keyword",
			wantMatch: true,
		},
		{
			name:      "a technology match is reported as such",
			advisory:  db.CVEAdvisory{Vendor: "jQuery Foundation", Product: "jQuery"},
			wantKind:  "technology",
			wantMatch: true,
		},
		{
			name:      "an unrelated product does not match",
			advisory:  db.CVEAdvisory{Vendor: "Zimbra", Product: "Zimbra Collab"},
			wantKind:  "",
			wantMatch: false,
		},
		{
			name:      "an advisory with no vendor or product does not match",
			advisory:  db.CVEAdvisory{},
			wantKind:  "",
			wantMatch: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kind, matched := matchAdvisoryToAsset(names, tc.advisory)
			if matched != tc.wantMatch {
				t.Fatalf("matched = %v, want %v", matched, tc.wantMatch)
			}
			if matched && kind != tc.wantKind {
				t.Errorf("kind = %q, want %q", kind, tc.wantKind)
			}
		})
	}
}

func TestAdvisorySeverity(t *testing.T) {
	cases := []struct {
		name     string
		advisory vulnfeed.Advisory
		want     string
	}{
		{"kev ransomware is critical", vulnfeed.Advisory{InKEV: true, KEVRansomware: true, HasCVSS: true, CVSS: 9.8}, "critical"},
		{"kev is at least high", vulnfeed.Advisory{InKEV: true, HasCVSS: true, CVSS: 4.0}, "high"},
		{"score 9.6 is critical", vulnfeed.Advisory{HasCVSS: true, CVSS: 9.6}, "critical"},
		{"score 7.4 is high", vulnfeed.Advisory{HasCVSS: true, CVSS: 7.4}, "high"},
		{"score 6.1 is medium", vulnfeed.Advisory{HasCVSS: true, CVSS: 6.1}, "medium"},
		{"score 3.3 is low", vulnfeed.Advisory{HasCVSS: true, CVSS: 3.3}, "low"},
		// An unscored advisory still carries a known severity: an unknown one is
		// dropped by every channel that sets min_severity.
		{"unscored is info", vulnfeed.Advisory{}, "info"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := advisorySeverity(tc.advisory); got != tc.want {
				t.Errorf("advisorySeverity = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAdvisoryVulnClassDropsFeedPlaceholders(t *testing.T) {
	cases := []struct {
		name     string
		advisory vulnfeed.Advisory
		want     string
	}{
		{"vendor and product", vulnfeed.Advisory{Vendor: "Fortinet", Product: "FortiOS"}, "Fortinet/FortiOS"},
		{"cvelist writes n/a as the vendor", vulnfeed.Advisory{Vendor: "n/a", Product: "DoraCMS"}, "DoraCMS"},
		{"vendor equal to product", vulnfeed.Advisory{Vendor: "nginx", Product: "nginx"}, "nginx"},
		{"product only", vulnfeed.Advisory{Product: "lodash"}, "lodash"},
		{"nothing named", vulnfeed.Advisory{}, "cve"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := advisoryVulnClass(tc.advisory); got != tc.want {
				t.Errorf("advisoryVulnClass = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAdvisorySummaryCarriesTheKEVFacts(t *testing.T) {
	kev := vulnfeed.Advisory{
		Summary: "Out-of-bounds write in FortiSSLVPN", InKEV: true,
		KEVDateAdded: "2024-02-09", HasCVSS: true, CVSS: 9.6,
	}
	got := advisorySummary(kev)
	for _, want := range []string{"Out-of-bounds write", "added to CISA KEV on 2024-02-09", "CVSS 9.6"} {
		if !strings.Contains(got, want) {
			t.Errorf("summary missing %q: %q", want, got)
		}
	}
	// A KEV entry with no summary of its own still says why it matters.
	if only := advisorySummary(vulnfeed.Advisory{InKEV: true, KEVRansomware: true}); !strings.Contains(only, "ransomware") {
		t.Errorf("summary lost the ransomware note: %q", only)
	}
	if plain := advisorySummary(vulnfeed.Advisory{Summary: "nothing special"}); plain != "nothing special" {
		t.Errorf("an advisory with no feed facts was decorated: %q", plain)
	}
}
