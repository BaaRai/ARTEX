package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// A2 validator verdicts. A validator is a separate worker: it executes the
// control and reproduction experiments itself, then records whether the
// candidate finding agrees with what it measured. The verdict is never trusted
// to promote a finding on its own — server-side A1 assertions and the bound
// traffic snapshots still decide the machine verdict.
const (
	ValidatorAgree        = "agree"
	ValidatorReject       = "reject"
	ValidatorInconclusive = "inconclusive"
)

const (
	validatorReasonLimit    = 8000
	validatorNameLimit      = 128
	validatorTrafficIDLimit = 256
)

// ErrSelfValidation is returned when the finder tries to validate its own
// finding. A finder cannot self-verify by recording an "agree" verdict.
var ErrSelfValidation = errors.New("validator must be a different worker from the finder")

func ValidValidatorVerdict(v string) bool {
	switch v {
	case ValidatorAgree, ValidatorReject, ValidatorInconclusive:
		return true
	}
	return false
}

// FindingValidatorVerdict is one independent validation of a finding. NodeID
// points at the fact node carrying the blind validator result in the task
// graph; the node --validates--> finding edge is structural, not a causal
// parent, so the finding's lineage is unchanged.
type FindingValidatorVerdict struct {
	ID                    int64     `json:"id,string"`
	FindingID             int64     `json:"finding_id,string"`
	Validator             string    `json:"validator"`
	Verdict               string    `json:"verdict"`
	Reason                string    `json:"reason"`
	BaselineTrafficID     string    `json:"baseline_traffic_id,omitempty"`
	VerificationTrafficID string    `json:"verification_traffic_id,omitempty"`
	NodeID                *int64    `json:"node_id,string,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
}

// FindingValidatorVerdictInput is the write side. IDs and result are
// server-owned; callers cannot supply a node or a verified status.
type FindingValidatorVerdictInput struct {
	Validator             string
	Verdict               string
	Reason                string
	BaselineTrafficID     string
	VerificationTrafficID string
}

func (in FindingValidatorVerdictInput) validate() error {
	if len(in.Validator) == 0 || len(in.Validator) > validatorNameLimit {
		return fmt.Errorf("invalid validator name")
	}
	if !ValidValidatorVerdict(in.Verdict) {
		return fmt.Errorf("invalid validator verdict %q", in.Verdict)
	}
	if len(in.Reason) > validatorReasonLimit {
		return fmt.Errorf("validator reason too long")
	}
	if len(in.BaselineTrafficID) > validatorTrafficIDLimit || len(in.VerificationTrafficID) > validatorTrafficIDLimit {
		return fmt.Errorf("validator traffic id too long")
	}
	return nil
}

// RecordFindingValidatorVerdict stores a verdict, creates a confirmed fact node
// with a blind summary, and links it to the finding with a 'validates' edge in
// one transaction. A reject is kept as a visible graph artifact: the raw
// candidate finding is never deleted.
func (d *DB) RecordFindingValidatorVerdict(ctx context.Context, findingID int64, in FindingValidatorVerdictInput) (FindingValidatorVerdict, error) {
	var out FindingValidatorVerdict
	if findingID <= 0 {
		return out, fmt.Errorf("invalid finding id")
	}
	in.Validator = strings.TrimSpace(in.Validator)
	in.Reason = strings.TrimSpace(in.Reason)
	in.BaselineTrafficID = strings.TrimSpace(in.BaselineTrafficID)
	in.VerificationTrafficID = strings.TrimSpace(in.VerificationTrafficID)
	if err := in.validate(); err != nil {
		return out, err
	}

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return out, err
	}
	defer tx.Rollback()

	var worker string
	var findingNodeID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT worker, node_id FROM findings WHERE id=$1 FOR SHARE`, findingID).Scan(&worker, &findingNodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return out, ErrFindingNotFound
		}
		return out, err
	}
	if worker == in.Validator {
		return out, ErrSelfValidation
	}
	if !findingNodeID.Valid {
		return out, fmt.Errorf("finding %d has no exploration node", findingID)
	}
	var expID int64
	if err := tx.QueryRowContext(ctx, `SELECT exploration_id FROM exploration_nodes WHERE id=$1`, findingNodeID.Int64).Scan(&expID); err != nil {
		return out, err
	}

	// The graph node records only machine facts. The validator's prose stays on
	// the verdict row and in verification_note, never in a fact the planner
	// could read back as evidence for a new finding.
	payload := map[string]any{
		"subtype":                 "validator_verdict",
		"finding_id":              findingID,
		"validator":               in.Validator,
		"verdict":                 in.Verdict,
		"baseline_traffic_id":     in.BaselineTrafficID,
		"verification_traffic_id": in.VerificationTrafficID,
	}
	raw, _ := json.Marshal(payload)

	var verdictID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO finding_validator_verdicts
(finding_id, validator, verdict, reason, baseline_traffic_id, verification_traffic_id)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		findingID, in.Validator, in.Verdict, in.Reason, in.BaselineTrafficID, in.VerificationTrafficID).Scan(&verdictID); err != nil {
		return out, err
	}
	payload["verdict_id"] = verdictID
	raw, _ = json.Marshal(payload)

	var validatorNodeID int64
	if err := tx.QueryRowContext(ctx, `INSERT INTO exploration_nodes
(exploration_id, kind, payload, priority, state, origin)
VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		expID, KindFact, string(raw), 0, "confirmed", "validator").Scan(&validatorNodeID); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, expID, validatorNodeID, RelValidates, findingNodeID.Int64); err != nil {
		return out, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE finding_validator_verdicts SET node_id=$2 WHERE id=$1`, verdictID, validatorNodeID); err != nil {
		return out, err
	}

	var nodeID sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT id, finding_id, validator, verdict, reason,
COALESCE(baseline_traffic_id,''), COALESCE(verification_traffic_id,''), node_id, created_at
FROM finding_validator_verdicts WHERE id=$1`, verdictID).Scan(
		&out.ID, &out.FindingID, &out.Validator, &out.Verdict, &out.Reason,
		&out.BaselineTrafficID, &out.VerificationTrafficID, &nodeID, &out.CreatedAt); err != nil {
		return out, err
	}
	if nodeID.Valid {
		n := nodeID.Int64
		out.NodeID = &n
	}
	if err := tx.Commit(); err != nil {
		return out, err
	}
	return out, nil
}

// LatestFindingValidatorVerdict returns the most recent validator verdict, or
// nil when no independent validation has been recorded yet.
func (d *DB) LatestFindingValidatorVerdict(ctx context.Context, findingID int64) (*FindingValidatorVerdict, error) {
	var out FindingValidatorVerdict
	var nodeID sql.NullInt64
	err := d.QueryRowContext(ctx, `SELECT id, finding_id, validator, verdict, reason,
COALESCE(baseline_traffic_id,''), COALESCE(verification_traffic_id,''), node_id, created_at
FROM finding_validator_verdicts WHERE finding_id=$1 ORDER BY id DESC LIMIT 1`, findingID).Scan(
		&out.ID, &out.FindingID, &out.Validator, &out.Verdict, &out.Reason,
		&out.BaselineTrafficID, &out.VerificationTrafficID, &nodeID, &out.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if nodeID.Valid {
		n := nodeID.Int64
		out.NodeID = &n
	}
	return &out, nil
}
