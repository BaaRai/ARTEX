package cvss

import (
	"math"
	"strings"
	"testing"
)

// Goldens from the official CVSS v3.1 spec + NVD examples. Score tolerance is
// exactly 1e-9 per plan (spec roundup ceil(x*10)/10 makes results multiples of 0.1).
var goldenCases = []struct {
	vector   string
	wantBase float64
	wantSev  string
}{
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "high"},
	{"AV:P/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 2.1, "low"},               // NVD scores this 2.1 (CVE-2026-18591, CVE-2026-46167, CVE-2026-98110)
	{"AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"},            // spec example, scope changed
	{"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"}, // prefix tolerated
	{"av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h", 9.8, "critical"},          // lowercase tolerated
}

func TestAnalyzeGoldens(t *testing.T) {
	for _, c := range goldenCases {
		t.Run(c.vector, func(t *testing.T) {
			got, err := Analyze(c.vector)
			if err != nil {
				t.Fatalf("Analyze(%q) error = %v, want nil", c.vector, err)
			}
			if diff := math.Abs(got.Base - c.wantBase); diff > 1e-9 {
				t.Errorf("Base = %v, want %v (diff %g)", got.Base, c.wantBase, diff)
			}
			if got.Severity != c.wantSev {
				t.Errorf("Severity = %q, want %q", got.Severity, c.wantSev)
			}
		})
	}
}

// Invalid vectors must fail with an error that names the offending metric code
// (route layer surfaces the message verbatim: e.g. "bad metric AV").
var invalidCases = []struct {
	vector  string
	wantSub string // substring expected in the error; "" = any error
}{
	{"AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV"}, // bad value
	{"AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H", "PR"},      // missing PR
	{"", ""},                                      // empty string
	{"CVSS:3.1/", ""},                             // prefix only
	// U is not a PR value: it has no weight, so it used to score 5.9.
	{"CVSS:3.1/AV:N/AC:L/PR:U/UI:N/S:U/C:H/I:H/A:H", "PR"},
}

func TestAnalyzeInvalid(t *testing.T) {
	for _, c := range invalidCases {
		t.Run(c.vector, func(t *testing.T) {
			_, err := Analyze(c.vector)
			if err == nil {
				t.Fatalf("Analyze(%q) error = nil, want error", c.vector)
			}
			if c.wantSub != "" && !strings.Contains(err.Error(), c.wantSub) {
				t.Errorf("error = %q, want substring %q", err.Error(), c.wantSub)
			}
		})
	}
}

// The canonical vector is what gets stored and exported, so it carries the
// CVSS:3.1 label the spec (§6) requires, whether or not the input had it.
func TestAnalyzeCanonicalVectorIsLabelled(t *testing.T) {
	for _, in := range []string{"av:n/ac:l/pr:n/ui:n/s:u/c:h/i:n/a:n", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"} {
		got, err := Analyze(in)
		if err != nil {
			t.Fatal(err)
		}
		if got.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" {
			t.Errorf("Analyze(%q).Vector = %q, want the CVSS:3.1-labelled canonical form", in, got.Vector)
		}
	}
}

func TestAnalyzeValidNoFalsePositive(t *testing.T) {
	// A second valid vector that is easy to confuse with the missing-A malformed one.
	got, err := Analyze("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N")
	if err != nil {
		t.Fatalf("Analyze(valid) error = %v, want nil", err)
	}
	if got.Base != 9.1 || got.Severity != "critical" { // C:H I:H A:N => 9.1 critical (classic RCE shape)
		t.Errorf("got Base=%v Sev=%q, want 9.1 critical", got.Base, got.Severity)
	}
}
