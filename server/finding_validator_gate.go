package server

import (
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
)

const validatorNoteLimit = 240

// applyValidatorGate folds an independent validator verdict into the machine
// verdict. A reject always blocks verification; an agree is only meaningful
// when the validator's own baseline and verification traffic are bound to the
// finding with the matching roles. The gate never turns a non-verified status
// into verified — it only withholds verification.
//
// Findings with A1 assertions require a validator verdict. Findings without
// assertions keep the legacy S1 path for compatibility; that path will be
// gated when the validator is wired into default report_finding flow.
func applyValidatorGate(status, note string, verdict *db.FindingValidatorVerdict, bindings []db.FindingTrafficBinding, hasAssertions bool) (string, string) {
	if verdict == nil {
		if hasAssertions {
			return db.VerificationUnverified, "no independent validator verdict"
		}
		return status, note
	}
	if verdict.Verdict != db.ValidatorAgree {
		return db.VerificationUnverified, fmt.Sprintf("validator %s: %s", verdict.Verdict, shortValidatorReason(verdict.Reason))
	}
	for _, want := range []struct{ id, role string }{
		{verdict.BaselineTrafficID, "baseline"},
		{verdict.VerificationTrafficID, "verification"},
	} {
		if want.id == "" {
			return db.VerificationUnverified, "validator did not execute the " + want.role + " run"
		}
		found := false
		for _, b := range bindings {
			if b.Role == want.role && (b.Snapshot.ID == want.id || b.Snapshot.SourceTrafficID == want.id) {
				found = true
				break
			}
		}
		if !found {
			return db.VerificationUnverified, "validator " + want.role + " traffic is not bound to the finding"
		}
	}
	return status, note
}

func shortValidatorReason(reason string) string {
	r := []rune(strings.TrimSpace(normalizeEvidenceText(reason)))
	if len(r) > validatorNoteLimit {
		r = append(r[:validatorNoteLimit-1], '…')
	}
	return string(r)
}
