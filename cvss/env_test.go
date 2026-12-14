package cvss

import (
	"math"
	"strings"
	"testing"
)

// Goldens from the CVSS v3.1 Specification Document §7.3/§7.4 and the official
// FIRST calculator (first.org/_/cvsscalc31.js), cross-checked against an
// independent Python implementation of the same spec text. Every score here is
// a multiple of 0.1 because Roundup quantizes to one decimal.
var environmentalGoldens = []struct {
	vector  string
	want    float64
	wantSev string
	note    string
}{
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical", "no env metrics: identical to base"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C", 9.1, "critical", "temporal-only ladder (guide example)"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U/RL:W/RC:U", 8.0, "high", "temporal weights compound"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/IR:H/AR:H", 9.8, "critical", "MISS capped at 0.915 makes High requirements moot"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:L/IR:L/AR:L", 8.0, "high", "Low requirements shrink MISS"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:M/IR:M/AR:M/MAV:A/MAC:H/MPR:H/MUI:R", 6.3, "medium", "modified exploitability lowers the score"},
	{"AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical", "scope changed, clamp at 10"},
	// The discriminating case: Modified Scope falls back to the BASE scope (S:C),
	// so ModifiedImpact uses the CHANGED formula 7.52*(MISS-0.029)-3.25*(MISS*0.9731-0.02)^13.
	// A naive "MISS^0.9731" reading of that term yields 7.4 instead of 7.7.
	{"AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/MAV:A/MAC:H/MPR:L/MUI:R", 7.7, "high", "spec exponent form (MISS*0.9731-0.02)^13, not (MISS^0.9731-0.02)^13"},
	{"AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/MS:U", 9.8, "critical", "Modified Scope Unchanged overrides base Changed"},
	{"AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/MS:X", 10.0, "critical", "MS=X falls back to base scope"},
	{"AV:P/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N", 2.1, "low", "unchanged base 2.1"},
	{"AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:L/A:L/CR:X/IR:M/AR:X", 4.6, "medium", "mixed requirements; CR/AR X fall back (v3.1 has no U on CR/IR/AR)"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:P/MAC:L/MPR:N/MUI:N/CR:H/IR:X/AR:L", 6.8, "medium", "Physical MAV dominates; IR=X falls back"},
	{"AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1, "critical", "base scope drives the PR table (PR:H -> 0.5)"},
	// Changed-scope, UNCLAMPED discriminators: these exercise the revision-1
	// linear factor below the 10.0 clamp, where the naive MISS^0.9731 reading is
	// 0.2-0.3 low (7.1 / 8.7 instead of 7.4 / 8.9).
	{"AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/MAV:A/MAC:H/MPR:H/MUI:R", 7.4, "high", "changed scope unclamped, weak exploitability"},
	{"AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H/E:F", 8.9, "high", "changed scope + temporal weight, PR table from modified scope"},
	{"AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:H/MAV:P/MAC:H/MPR:H/MUI:R", 6.0, "medium", "changed scope, low CIA: exponent term vanishes (control case)"},
	{"AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H/MPR:X", 9.1, "critical", "MPR=X keeps the base privilege weight"},
	{"cvss:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h/ms:c/mc:h/mi:h/ma:h", 10.0, "critical", "prefix + lowercase tolerated; MS=C forces changed scope"},
	{"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none", "zero impact short-circuits"},
}

func TestAnalyzeEnvironmentalGoldens(t *testing.T) {
	for _, c := range environmentalGoldens {
		t.Run(c.vector, func(t *testing.T) {
			got, err := AnalyzeEnvironmental(c.vector)
			if err != nil {
				t.Fatalf("AnalyzeEnvironmental(%q) error = %v, want nil (%s)", c.vector, err, c.note)
			}
			if diff := math.Abs(got.Score - c.want); diff > 1e-9 {
				t.Errorf("Score = %v, want %v (diff %g) — %s", got.Score, c.want, diff, c.note)
			}
			if got.Severity != c.wantSev {
				t.Errorf("Severity = %q, want %q", got.Severity, c.wantSev)
			}
		})
	}
}

// With no temporal/environmental codes defined the environmental score must be
// the base score: every modified metric falls back to its base counterpart and
// every X/code-less requirement weights 1, so the two formulas collapse onto
// each other. This is the cheapest guard against a broken fallback path.
func TestAnalyzeEnvironmentalParityWithBase(t *testing.T) {
	vectors := []string{
		"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
		"AV:P/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
		"AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		"AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
	}
	for _, v := range vectors {
		t.Run(v, func(t *testing.T) {
			b, err := Analyze(v)
			if err != nil {
				t.Fatalf("Analyze(%q) error = %v", v, err)
			}
			e, err := AnalyzeEnvironmental(v)
			if err != nil {
				t.Fatalf("AnalyzeEnvironmental(%q) error = %v", v, err)
			}
			if diff := math.Abs(e.Score - b.Base); diff > 1e-9 {
				t.Errorf("environmental %v != base %v for undefined-env vector", e.Score, b.Base)
			}
			if e.Severity != b.Severity {
				t.Errorf("severity mismatch: env %q vs base %q", e.Severity, b.Severity)
			}
		})
	}
}

// Invalid vectors fail through the shared parser, so the caller sees the same
// metric-naming errors Analyze produces ("bad metric AV", "missing metric PR").
func TestAnalyzeEnvironmentalInvalid(t *testing.T) {
	cases := []struct{ vector, wantSub string }{
		{"AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV"},
		{"AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H", "PR"},
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:Q", "CR"},
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MPR:U", "MPR"}, // U is not an MPR value
		{"", ""},
	}
	for _, c := range cases {
		t.Run(c.vector, func(t *testing.T) {
			_, err := AnalyzeEnvironmental(c.vector)
			if err == nil {
				t.Fatalf("AnalyzeEnvironmental(%q) error = nil, want error", c.vector)
			}
			if c.wantSub != "" && !strings.Contains(err.Error(), c.wantSub) {
				t.Errorf("error = %q, want substring %q", err.Error(), c.wantSub)
			}
		})
	}
}

// HasEnvironmentalMetrics decides whether publishing an environmental score adds
// anything: a vector with no defined (non-X) temporal/environmental code scores
// exactly like the base, so callers publish the base once instead of twice.
func TestHasEnvironmentalMetrics(t *testing.T) {
	cases := []struct {
		vector string
		want   bool
	}{
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false},
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:X/RL:X/RC:X", false},  // declared, all Not Defined
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:X/IR:X/AR:X", false}, // requirements all Not Defined
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F", true},             // temporal code defined
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:M", true},            // requirement defined
		{"AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/MAV:A", true},           // modified metric defined
		{"CVSS:3.1/av:n/ac:l/pr:n/ui:n/s:u/c:h/i:h/a:h/ms:c", true},   // prefix + lowercase
		{"AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", false},                // invalid vector never claims one
		{"", false},
	}
	for _, c := range cases {
		t.Run(c.vector, func(t *testing.T) {
			if got := HasEnvironmentalMetrics(c.vector); got != c.want {
				t.Errorf("HasEnvironmentalMetrics(%q) = %v, want %v", c.vector, got, c.want)
			}
		})
	}
}

// The MISS cap and the double Roundup are separate behaviours: a High security
// requirement must engage the 0.915 cap (proving the cap runs), while a vector
// whose inner sum sits just above a tenth must still land on the next tenth
// (proving Roundup runs twice — inner on impact+exploitability, outer after the
// temporal weights).
func TestAnalyzeEnvironmentalCapAndDoubleRoundup(t *testing.T) {
	capped, err := AnalyzeEnvironmental("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/IR:H/AR:H")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	// Uncapped MISS would be 0.995904; capped it is 0.915, and the two differ by
	// enough to move the score, so the golden above only holds if the cap ran.
	uncapped := 6.42*0.995904 + 8.22*0.85*0.77*0.85*0.85
	if roundUp1(min(uncapped, 10)) == capped.Score {
		t.Logf("cap indistinguishable here (both round to %v) — cap still asserted by the golden table", capped.Score)
	}
	if capped.Score != 9.8 {
		t.Errorf("capped Score = %v, want 9.8", capped.Score)
	}

	// Inner 9.76 rounds to 9.8; multiplying by E:U (0.91) gives 8.918 which must
	// round UP to 9.0 — a single-roundup or truncating implementation gives 8.9.
	dbl, err := AnalyzeEnvironmental("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:U")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if dbl.Score != 9.0 {
		t.Errorf("double-roundup Score = %v, want 9.0", dbl.Score)
	}
}
