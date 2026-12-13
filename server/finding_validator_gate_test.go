package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestApplyValidatorGate(t *testing.T) {
	bindings := []db.FindingTrafficBinding{
		{Role: "baseline", Snapshot: db.TrafficEvidenceSnapshot{ID: "ctrl", SourceTrafficID: "ctrl-src"}},
		{Role: "verification", Snapshot: db.TrafficEvidenceSnapshot{ID: "repro", SourceTrafficID: "repro-src"}},
	}
	agree := &db.FindingValidatorVerdict{
		Verdict: db.ValidatorAgree, BaselineTrafficID: "ctrl", VerificationTrafficID: "repro",
	}
	cases := []struct {
		name     string
		status   string
		verdict  *db.FindingValidatorVerdict
		bindings []db.FindingTrafficBinding
		hasA1    bool
		want     string
		noteHas  string
	}{
		{"legacy without validator", db.VerificationVerified, nil, nil, false, db.VerificationVerified, ""},
		{"A1 without validator", db.VerificationVerified, nil, nil, true, db.VerificationUnverified, "no independent validator verdict"},
		{"reject blocks", db.VerificationVerified, &db.FindingValidatorVerdict{Verdict: db.ValidatorReject, Reason: "control also triggered"}, bindings, true, db.VerificationUnverified, "validator reject: control also triggered"},
		{"inconclusive blocks", db.VerificationVerified, &db.FindingValidatorVerdict{Verdict: db.ValidatorInconclusive}, bindings, true, db.VerificationUnverified, "validator inconclusive"},
		{"agree without traffic blocks", db.VerificationVerified, &db.FindingValidatorVerdict{Verdict: db.ValidatorAgree, BaselineTrafficID: "ctrl"}, bindings, true, db.VerificationUnverified, "verification run"},
		{"agree with unbound traffic blocks", db.VerificationVerified, &db.FindingValidatorVerdict{Verdict: db.ValidatorAgree, BaselineTrafficID: "other", VerificationTrafficID: "repro"}, bindings, true, db.VerificationUnverified, "baseline traffic is not bound"},
		{"agree on source ids passes", db.VerificationVerified, &db.FindingValidatorVerdict{Verdict: db.ValidatorAgree, BaselineTrafficID: "ctrl-src", VerificationTrafficID: "repro-src"}, bindings, true, db.VerificationVerified, ""},
		{"agree does not promote", db.VerificationUnverified, agree, bindings, true, db.VerificationUnverified, ""},
		{"agree passes with A1", db.VerificationVerified, agree, bindings, true, db.VerificationVerified, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status, note := applyValidatorGate(tc.status, "", tc.verdict, tc.bindings, tc.hasA1)
			if status != tc.want {
				t.Fatalf("status %q, want %q (note %q)", status, tc.want, note)
			}
			if tc.noteHas != "" && !strings.Contains(note, tc.noteHas) {
				t.Fatalf("note %q does not contain %q", note, tc.noteHas)
			}
		})
	}
}

func TestShortValidatorReasonCapsAndNormalizes(t *testing.T) {
	got := shortValidatorReason("  first\nsecond  " + strings.Repeat("x", 400))
	if strings.ContainsAny(got, "\n") || strings.HasPrefix(got, " ") {
		t.Fatalf("reason not normalized: %q", got)
	}
	if len([]rune(got)) > validatorNoteLimit {
		t.Fatalf("reason too long: %d", len([]rune(got)))
	}
}
