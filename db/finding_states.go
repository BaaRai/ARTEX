package db

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// The richer 8-state evidence model (spec P1), layered on the existing
// verification_status column. The legacy states (VerificationUnverified etc.)
// remain valid and are treated as aliases of the canonical states below, so no
// stored value or existing caller breaks.
const (
	StateObservation       = "observation"        // seen, not yet assessed (alias: not_assessed)
	StateSuspected         = "suspected"          // plausible, unproven (alias: unverified)
	StateEvidenceSupported = "evidence_supported" // evidence gathered, not independently confirmed
	StateVerified          = "verified"           // independently reviewer-confirmed with evidence
	StateInconclusive      = "inconclusive"       // could not determine (alias: blocked)
	StateFalsePositive     = "false_positive"     // determined not a real issue
	StateRemediated        = "remediated"         // previously real, now fixed
	StateRegression        = "regression"         // remediated issue has returned
)

// canonicalState maps a stored state (legacy or canonical) to its canonical
// form. Unknown values are returned unchanged.
func canonicalState(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", VerificationNotAssessed, StateObservation:
		return StateObservation
	case VerificationUnverified, StateSuspected:
		return StateSuspected
	case VerificationBlocked, StateInconclusive:
		return StateInconclusive
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

var canonicalStates = map[string]bool{
	StateObservation: true, StateSuspected: true, StateEvidenceSupported: true,
	StateVerified: true, StateInconclusive: true, StateFalsePositive: true,
	StateRemediated: true, StateRegression: true,
}

// ValidFindingState reports whether s is a known state (canonical or legacy).
func ValidFindingState(s string) bool {
	return canonicalStates[canonicalState(s)]
}

// RequiresIndependentReviewer reports whether reaching state `to` requires an
// independent reviewer. Only promotion to "verified" does: a finding is never
// auto-verified by the same agent that raised it.
func RequiresIndependentReviewer(to string) bool {
	return canonicalState(to) == StateVerified
}

// verifiablePredecessors are the states from which a finding may be promoted to
// "verified": there must already be gathered or returned evidence.
var verifiablePredecessors = map[string]bool{
	StateSuspected:         true,
	StateEvidenceSupported: true,
	StateRegression:        true,
	StateRemediated:        true,
}

// CanTransition reports whether a finding may move from state `from` to state
// `to`. The model is deliberately permissive for non-verified states (operators
// and agents reclassify freely as evidence changes), but promotion to
// "verified" is gated: it requires an independent reviewer AND a predecessor
// state that already carries evidence. Same-state is allowed as a no-op for
// every state except "verified": re-stamping an already-verified finding (which
// replaces its reviewer provenance) still requires an independent reviewer, so a
// non-independent writer cannot overwrite who verified it through the same-state
// path.
func CanTransition(from, to string, independentReviewer bool) (bool, string) {
	cf, ct := canonicalState(from), canonicalState(to)
	if !canonicalStates[ct] {
		return false, fmt.Sprintf("unknown target state %q", to)
	}
	if cf == ct {
		if ct == StateVerified && !independentReviewer {
			return false, "re-verifying an already-verified finding requires an independent reviewer"
		}
		return true, ""
	}
	if ct == StateVerified {
		if !independentReviewer {
			return false, "promotion to verified requires an independent reviewer"
		}
		if !verifiablePredecessors[cf] {
			return false, fmt.Sprintf("cannot verify directly from %q; gather evidence first", cf)
		}
	}
	return true, ""
}

// ConfidenceTier is the evidence-based confidence label for a finding, derived
// from its state and POE level. It is a named tier, never an invented numeric
// score, and is independent of severity (impact). POE (proof-of-exploit) level
// 0-4 refines the middle tiers.
func ConfidenceTier(state string, poe int) string {
	switch canonicalState(state) {
	case StateVerified, StateRegression:
		return "confirmed"
	case StateEvidenceSupported:
		if poe >= 2 {
			return "probable"
		}
		return "potential"
	case StateSuspected:
		return "potential"
	case StateInconclusive:
		return "unknown"
	case StateFalsePositive:
		return "false_positive"
	case StateRemediated:
		return "remediated"
	default: // observation
		return "informational"
	}
}

// FindingVerification is the current verification view of a finding.
type FindingVerification struct {
	Status     string `json:"status"`
	POELevel   int    `json:"poe_level"`
	Note       string `json:"verification_note"`
	VerifiedBy string `json:"verified_by"`
	VerifiedAt *string `json:"verified_at,omitempty"`
}

// GetFindingVerification loads a finding's verification view.
func (d *DB) GetFindingVerification(findingID int64) (*FindingVerification, error) {
	v := &FindingVerification{}
	var verifiedAt *string
	err := d.QueryRow(`SELECT COALESCE(verification_status,''), COALESCE(poe_level,0),
	        COALESCE(verification_note,''), COALESCE(verified_by,''), to_char(verified_at,'YYYY-MM-DD"T"HH24:MI:SSOF')
	   FROM findings WHERE id=$1`, findingID).
		Scan(&v.Status, &v.POELevel, &v.Note, &v.VerifiedBy, &verifiedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrFindingNotFound
	}
	if err != nil {
		return nil, err
	}
	v.VerifiedAt = verifiedAt
	return v, nil
}

// PromoteFindingVerification transitions a finding to a new state with the
// transition rules enforced, including the independent-reviewer gate for
// "verified". When promoting to verified, reviewer must be non-empty and
// independent true, and verified_by/verified_at are stamped. Other states clear
// the reviewer stamp. It never deletes evidence or prior status history.
func (d *DB) PromoteFindingVerification(findingID int64, to, reviewer string, independent bool, poe int, note string) error {
	if !ValidFindingState(to) {
		return fmt.Errorf("invalid finding state %q", to)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	cur, err := d.GetFindingVerification(findingID)
	if err != nil {
		return err
	}
	if ok, reason := CanTransition(cur.Status, to, independent); !ok {
		return errors.New(reason)
	}
	if canonicalState(to) == StateVerified {
		if strings.TrimSpace(reviewer) == "" {
			return errors.New("verified requires a reviewer identity")
		}
		res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3,
		        verification_note=$4, verified_by=$5, verified_at=now() WHERE id=$1`,
			findingID, to, poe, note, reviewer)
		return affectedRows(res, err)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3,
	        verification_note=$4, verified_by='', verified_at=NULL WHERE id=$1`,
		findingID, to, poe, note)
	return affectedRows(res, err)
}

// affectedRows maps an UPDATE result to ErrFindingNotFound when no row matched.
func affectedRows(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrFindingNotFound
	}
	return nil
}
