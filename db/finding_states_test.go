package db

import "testing"

func TestValidFindingStateAcceptsLegacyAndCanonical(t *testing.T) {
	valid := []string{
		"", // -> observation
		VerificationNotAssessed, VerificationUnverified, VerificationBlocked,
		VerificationVerified, VerificationFalsePositive,
		StateObservation, StateSuspected, StateEvidenceSupported, StateVerified,
		StateInconclusive, StateFalsePositive, StateRemediated, StateRegression,
	}
	for _, s := range valid {
		if !ValidFindingState(s) {
			t.Errorf("expected %q to be valid", s)
		}
	}
	if ValidFindingState("bogus") {
		t.Error("bogus must be invalid")
	}
}

func TestRequiresIndependentReviewer(t *testing.T) {
	if !RequiresIndependentReviewer(StateVerified) {
		t.Error("verified must require a reviewer")
	}
	for _, s := range []string{StateSuspected, StateEvidenceSupported, StateRemediated, StateFalsePositive} {
		if RequiresIndependentReviewer(s) {
			t.Errorf("%s must not require a reviewer", s)
		}
	}
}

func TestCanTransition(t *testing.T) {
	cases := []struct {
		from, to    string
		independent bool
		want        bool
	}{
		{StateObservation, StateSuspected, false, true},
		{StateSuspected, StateEvidenceSupported, false, true},
		{StateEvidenceSupported, StateVerified, true, true},   // reviewed from evidence
		{StateEvidenceSupported, StateVerified, false, false}, // no reviewer
		{StateObservation, StateVerified, true, false},        // no evidence predecessor
		{StateSuspected, StateVerified, true, true},
		{StateVerified, StateRemediated, false, true},
		{StateRemediated, StateRegression, false, true},
		{StateRegression, StateVerified, true, true},  // re-confirm regression
		{StateVerified, StateVerified, true, true},    // re-verify: allowed only with an independent reviewer
		{StateVerified, StateVerified, false, false},  // re-verify without independence must not overwrite provenance
		{StateObservation, StateObservation, false, true}, // ordinary same-state no-op still allowed
		{StateSuspected, "bogus", false, false},
		// legacy aliases participate
		{VerificationUnverified, StateVerified, true, true},
		{VerificationNotAssessed, StateVerified, true, false},
	}
	for _, c := range cases {
		got, reason := CanTransition(c.from, c.to, c.independent)
		if got != c.want {
			t.Errorf("CanTransition(%q->%q, indep=%v)=%v want %v (reason=%q)", c.from, c.to, c.independent, got, c.want, reason)
		}
		if !got && reason == "" {
			t.Errorf("transition %q->%q denied without reason", c.from, c.to)
		}
	}
}

func TestConfidenceTier(t *testing.T) {
	cases := []struct {
		state string
		poe   int
		want  string
	}{
		{StateVerified, 0, "confirmed"},
		{StateRegression, 0, "confirmed"},
		{StateEvidenceSupported, 3, "probable"},
		{StateEvidenceSupported, 1, "potential"},
		{StateSuspected, 0, "potential"},
		{StateInconclusive, 0, "unknown"},
		{StateFalsePositive, 0, "false_positive"},
		{StateRemediated, 0, "remediated"},
		{StateObservation, 0, "informational"},
		{VerificationUnverified, 0, "potential"}, // legacy alias -> suspected
		{VerificationBlocked, 0, "unknown"},       // legacy alias -> inconclusive
	}
	for _, c := range cases {
		if got := ConfidenceTier(c.state, c.poe); got != c.want {
			t.Errorf("ConfidenceTier(%q,%d)=%q want %q", c.state, c.poe, got, c.want)
		}
	}
}
