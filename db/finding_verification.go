package db

import (
	"database/sql"
	"fmt"
)

// Machine-checked verification state of a finding (S1). Kept apart from
// findings.status, which is the human disposition. Values are validated here
// (server-side), not by a CHECK constraint, like the other findings columns.
const (
	VerificationVerified      = "verified"
	VerificationUnverified    = "unverified"
	VerificationBlocked       = "blocked"
	VerificationNotAssessed   = "not_assessed"
	VerificationFalsePositive = "false_positive"
)

// ActivityKindOOBCallback identifies an actually observed out-of-band callback.
// The activity writer, not the reporting model, supplies its metadata.
const (
	ActivityKindOOBCallback       = "oob_callback"
	ActivityKindOOBCallbackReview = "oob_callback_review"
	OOBCallbackToolDNSLog         = "dnslog"
	OOBCallbackSourceTarget       = "target_response"
)

// OOBCallbackActivityMetadata is the DNSLog writer's evidence-linkage contract.
// Only stable identifiers participate in validation; payload contents and other
// sensitive observations remain outside this structure.
type OOBCallbackActivityMetadata struct {
	Source                 string `json:"source"`
	OOBCallback            bool   `json:"oob_callback"`
	TaskID                 int64  `json:"task_id"`
	AllocationID           string `json:"allocation_id"`
	LateCallback           bool   `json:"late_callback,omitempty"`
	ReviewStatus           string `json:"review_status,omitempty"`
	RecordedEventRef       string `json:"recorded_event_ref,omitempty"`
	FindingVerificationRef string `json:"finding_verification_ref,omitempty"`
}

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
}

// FindingRecordedActivity reads one recorded activity only when it belongs to
// the finding's live originating task or that task's authorized direct sources.
// In particular, a globally valid activity ID from an unrelated task is not a
// valid verification reference. It reuses the source-aware activity read
// boundary rather than introducing a parallel provenance store.
func (d *DB) FindingRecordedActivity(findingID, activityID int64) (*Activity, int64, error) {
	var explorationID, taskID int64
	err := d.QueryRow(`SELECT t.exploration_id, t.id
		FROM findings f
		JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
		WHERE f.id=$1`, findingID).Scan(&explorationID, &taskID)
	if err == sql.ErrNoRows {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	activities, err := d.Exploration(explorationID).ActivityByIDsWithSources([]int64{activityID})
	if err != nil {
		return nil, 0, err
	}
	if len(activities) == 0 {
		return nil, 0, nil
	}
	if len(activities) != 1 {
		return nil, 0, fmt.Errorf("ambiguous recorded activity %d", activityID)
	}
	return &activities[0], taskID, nil
}

// SetFindingVerification records the verification state, POE level and note on
// the standalone findings row. It does not touch status, report or evidence.
func (d *DB) SetFindingVerification(findingID int64, status string, poe int, note string) error {
	if !ValidVerificationStatus(status) {
		return fmt.Errorf("invalid verification status %q", status)
	}
	if poe < 0 || poe > 4 {
		return fmt.Errorf("invalid POE level %d (want 0-4)", poe)
	}
	res, err := d.Exec(`UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1`,
		findingID, status, poe, note)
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
