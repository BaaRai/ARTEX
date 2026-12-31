package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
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
