package traffic

import (
	"strings"
	"testing"
)

// A sample the store never returned is a zero blindSample, and two of them look
// identical: a mistyped or stale ID as the baseline and as the false probe made
// the comparison report a boolean split that no request produced.
func TestBlindBooleanOracleRefusesAnEmptyBaseline(t *testing.T) {
	var zero []blindSample
	for i := 0; i < 2; i++ {
		zero = append(zero, blindSample{})
	}
	probes := []blindSample{{stats: BlindSampleStats{ID: "real", Status: 200, BodyBytes: 120}, tokens: bodyTokenSet("hello world")}}
	o := evalBooleanOracle(zero, probes, zero[:1])
	if o.BooleanBlindAnomaly {
		t.Fatalf("a baseline with no recorded response reported an oracle: %q", o.Summary)
	}
	if !strings.Contains(o.Summary, "no recorded response") {
		t.Errorf("summary does not say why there is no verdict: %q", o.Summary)
	}
}

// The requested ids the store returned are separated from the ones it did not,
// in the order asked for, so a missing exchange cannot stand in as a sample.
func TestSplitKnownIDs(t *testing.T) {
	found := map[string]blindSample{"a": {}, "c": {}}
	known, missing := splitKnownIDs([]string{"a", "b", "c", "d"}, found)
	if strings.Join(known, ",") != "a,c" {
		t.Errorf("known = %v, want a,c", known)
	}
	if strings.Join(missing, ",") != "b,d" {
		t.Errorf("missing = %v, want b,d", missing)
	}
}
