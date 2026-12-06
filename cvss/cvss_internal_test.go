package cvss

import (
	"math"
	"strings"
	"testing"
)

// Internal coverage for the pieces golden vectors never reach: error paths,
// the spec ROUNDUP edge behaviour, severity bands and the accepted-but-ignored
// temporal/environmental metrics (recorded onda-5 decision).

func TestAnalyzeErrorPaths(t *testing.T) {
	cases := []struct{ name, vector, wantErr string }{
		{"segment without colon", "AVN/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"},
		{"empty code", ":N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"},
		{"empty value", "AV:/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "malformed"},
		{"duplicate metric", "AV:N/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "duplicate metric AV"},
		{"invalid value", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `bad metric AV: invalid value "X"`},
		{"unknown code", "AV:N/XX:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", `bad metric XX`},
		{"missing base metric", "AV:N/AC:L/UI:N/S:U/C:H/I:H/A:H", "missing metric PR"},
		{"empty string", "", "malformed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Analyze(c.vector)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("Analyze(%q) error = %v, want containing %q", c.vector, err, c.wantErr)
			}
		})
	}
}

func TestAnalyzeZeroImpactScoresNone(t *testing.T) {
	got, err := Analyze("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")
	if err != nil {
		t.Fatal(err)
	}
	if got.Base != 0 || got.Severity != "none" {
		t.Fatalf("zero impact must score 0/none, got %v/%s", got.Base, got.Severity)
	}
}

func TestTemporalAndEnvironmentalAcceptedButIgnored(t *testing.T) {
	const base = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	plain, err := Analyze(base)
	if err != nil {
		t.Fatal(err)
	}
	full, err := Analyze(base + "/E:F/RL:T/RC:C/CR:M/IR:M/AR:M/MAV:P/MAC:H/MPR:L/MUI:R/MS:C/MC:L/MI:L/MA:L")
	if err != nil {
		t.Fatalf("temporal+environmental codes must be accepted: %v", err)
	}
	if math.Abs(full.Base-plain.Base) > 1e-9 || full.Severity != plain.Severity {
		t.Fatalf("extra metrics changed the score: %v vs %v", full.Base, plain.Base)
	}
	// Canonical vector keeps token order and the extra codes verbatim.
	if !strings.HasSuffix(full.Vector, "MUI:R/MS:C/MC:L/MI:L/MA:L") {
		t.Fatalf("canonical vector lost the tail: %q", full.Vector)
	}
}

func TestRoundUp1Boundaries(t *testing.T) {
	cases := []struct {
		in   float64
		want float64
	}{
		{0, 0},
		{-1.5, 0},       // negative rounds to zero, never a phantom step
		{4.0, 4.0},      // already on a 0.1 boundary: kept
		{4.02, 4.1},     // spec roundup steps up
		{4.000004, 4.0}, // float noise inside one quantization unit collapses back
		{3.99999, 4.0},  // same, from below
		{6.999999, 7.0}, // quantized onto the boundary, kept there
		{0.0000049, 0},  // below one quantization unit collapses to zero
		{9.9999999, 10}, // clamped by the caller before this point anyway
	}
	for _, c := range cases {
		if got := roundUp1(c.in); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("roundUp1(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestSeverityBands(t *testing.T) {
	cases := []struct {
		score float64
		want  string
	}{
		{0, "none"}, {0.1, "low"}, {3.9, "low"},
		{4.0, "medium"}, {6.9, "medium"},
		{7.0, "high"}, {8.9, "high"},
		{9.0, "critical"}, {10, "critical"},
	}
	for _, c := range cases {
		if got := severityFor(c.score); got != c.want {
			t.Errorf("severityFor(%v) = %s, want %s", c.score, got, c.want)
		}
	}
}

func TestStringSetContains(t *testing.T) {
	set := newStringSet("NALP")
	if !set.Contains("N") || !set.Contains("P") {
		t.Fatal("members must be found")
	}
	if set.Contains("X") {
		t.Fatal("non-member rejected")
	}
	if set.Contains("") || set.Contains("NL") {
		t.Fatal("empty and multi-char values must not match substrings")
	}
	if newStringSet("").Contains("N") {
		t.Fatal("empty set contains nothing")
	}
}

func TestMetricValuesUnknownCode(t *testing.T) {
	if metricValues("ZZ").Contains("A") {
		t.Fatal("unknown code must yield an empty value set")
	}
}
