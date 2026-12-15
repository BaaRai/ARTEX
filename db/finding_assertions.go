package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// FindingAssertion is one machine-checkable proof requirement attached to a
// finding. Role is the experiment phase; Kind selects the evaluator. Spec is a
// JSON object whose fields depend on Kind. Result is updated in place whenever
// the server recomputes finding verification, so exported findings carry the
// exact verdict inputs alongside the immutable traffic snapshots.
type FindingAssertion struct {
	ID          int64           `json:"id,string"`
	FindingID   int64           `json:"finding_id,string"`
	Role        string          `json:"role"`
	Kind        string          `json:"kind"`
	TrafficID   string          `json:"traffic_id,omitempty"`
	Spec        json.RawMessage `json:"spec"`
	Result      string          `json:"result"`
	Detail      string          `json:"detail,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	EvaluatedAt *time.Time      `json:"evaluated_at,omitempty"`
}

// FindingAssertionInput is the write side of a FindingAssertion. IDs and
// results are server-owned: a caller cannot forge a pass by supplying them.
type FindingAssertionInput struct {
	Role      string          `json:"role"`
	Kind      string          `json:"kind"`
	TrafficID string          `json:"traffic_id,omitempty"`
	Spec      json.RawMessage `json:"spec"`
}

// AssertionOutcome is the evaluator's per-assertion result. Error is distinct
// from Fail: an unreadable snapshot or an unknown kind makes the whole verdict
// not_assessed rather than a confident unverified.
type AssertionOutcome struct {
	Pass   bool
	Detail string
}

const assertionDetailLimit = 2000

// ValidAssertionRole reports whether role is a known experiment phase.
// "control" is accepted as an alias for "baseline" and normalised on write.
func ValidAssertionRole(role string) bool {
	switch role {
	case "baseline", "control", "proof", "verification", "supporting":
		return true
	}
	return false
}

// ValidAssertionKind reports whether kind has a server-side evaluator.
func ValidAssertionKind(kind string) bool {
	switch kind {
	case "http_status", "header_match", "body_regex", "body_quote", "not_match",
		"diff_identity_assert", "json_path", "cors_headers", "dnslog_hit":
		return true
	}
	return false
}

func normaliseAssertionRole(role string) string {
	if role == "control" {
		return "baseline"
	}
	return role
}

func validAssertionSpec(spec json.RawMessage) bool {
	if len(spec) == 0 || !json.Valid(spec) {
		return false
	}
	var obj map[string]json.RawMessage
	return json.Unmarshal(spec, &obj) == nil && obj != nil
}

// ListFindingAssertions returns the assertions in write order.
func (d *DB) ListFindingAssertions(ctx context.Context, findingID int64) ([]FindingAssertion, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, role, kind, COALESCE(traffic_id,''), spec, result, detail, created_at, evaluated_at
FROM finding_assertions WHERE finding_id=$1 ORDER BY id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingAssertion
	for rows.Next() {
		var a FindingAssertion
		var spec []byte
		var evaluated *time.Time
		if err := rows.Scan(&a.ID, &a.FindingID, &a.Role, &a.Kind, &a.TrafficID, &spec, &a.Result, &a.Detail, &a.CreatedAt, &evaluated); err != nil {
			return nil, err
		}
		a.Spec = append(json.RawMessage(nil), spec...)
		a.EvaluatedAt = evaluated
		out = append(out, a)
	}
	return out, rows.Err()
}

// replaceFindingAssertionsTestHook lets tests inject a SQL failure inside the
// replacement transaction to verify the verdict and assertions roll back together.
var replaceFindingAssertionsTestHook func(ctx context.Context, tx *sql.Tx, findingID int64, inputs int) error

// ReplaceFindingAssertions atomically replaces a finding's assertion spec and
// resets every result to pending. Any stale verdict is discarded the moment the
// spec changes; when the last assertion is removed, the verified verdict is
// downgraded inside the same transaction, so a partial failure can never leave
// a verified finding with zero assertions. Callers must recompute verification
// after a successful replacement.
func (d *DB) ReplaceFindingAssertions(ctx context.Context, findingID int64, inputs []FindingAssertionInput) error {
	if findingID <= 0 {
		return fmt.Errorf("invalid finding id")
	}
	for i, in := range inputs {
		role := normaliseAssertionRole(in.Role)
		if !ValidAssertionRole(role) {
			return fmt.Errorf("assertion %d: invalid role %q", i, in.Role)
		}
		if !ValidAssertionKind(in.Kind) {
			return fmt.Errorf("assertion %d: invalid kind %q", i, in.Kind)
		}
		if !validAssertionSpec(in.Spec) {
			return fmt.Errorf("assertion %d: spec must be a JSON object", i)
		}
		if len(in.Spec) > 64<<10 {
			return fmt.Errorf("assertion %d: spec too large", i)
		}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Lock the finding before touching assertions so a concurrent verification
	// recompute cannot observe a half-replaced spec or re-verify a stale verdict.
	var locked int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&locked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding_assertions WHERE finding_id=$1`, findingID); err != nil {
		return err
	}
	for _, in := range inputs {
		spec := in.Spec
		if len(spec) == 0 {
			spec = json.RawMessage(`{}`)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO finding_assertions(finding_id, role, kind, traffic_id, spec)
VALUES ($1,$2,$3,NULLIF($4,''),$5::jsonb)`, findingID, normaliseAssertionRole(in.Role), in.Kind, in.TrafficID, string(spec)); err != nil {
			return err
		}
	}
	if replaceFindingAssertionsTestHook != nil {
		if err := replaceFindingAssertionsTestHook(ctx, tx, findingID, len(inputs)); err != nil {
			return err
		}
	}
	if len(inputs) == 0 {
		if _, err := tx.ExecContext(ctx, `UPDATE findings SET verification_status=$2,
			verification_note='assertion spec removed; verification must be re-established'
			WHERE id=$1 AND verification_status=$3`, findingID, VerificationUnverified, VerificationVerified); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// SetFindingAssertionResults persists evaluator outcomes and their IDs. Only
// rows belonging to findingID are touched, and outcomes for unknown IDs are
// ignored rather than inserted.
func (d *DB) SetFindingAssertionResults(ctx context.Context, findingID int64, outcomes map[int64]AssertionOutcome) error {
	if len(outcomes) == 0 {
		return nil
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for id, outcome := range outcomes {
		result := "fail"
		if outcome.Pass {
			result = "pass"
		}
		detail := truncateRunes(outcome.Detail, assertionDetailLimit)
		if _, err := tx.ExecContext(ctx, `UPDATE finding_assertions
SET result=$3, detail=$4, evaluated_at=now()
WHERE id=$1 AND finding_id=$2`, id, findingID, result, detail); err != nil {
			return err
		}
	}
	return tx.Commit()
}
