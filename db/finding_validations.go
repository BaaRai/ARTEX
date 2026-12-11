package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Autumn-27/artex/validators"
)

// ErrFindingNeedsValidation is returned by the status setters when a
// top-N-class finding (per validators.MatchClass) is being marked confirmed
// without a passing deterministic validation and without the operator
// override. The server maps it to HTTP 409 carrying the canonical class.
var ErrFindingNeedsValidation = errors.New("finding needs a passing deterministic validation before it can be marked confirmed")

// operatorOverrideKey marks requests made by a human through the HTTP status
// handlers: humans confirm on judgment, so the gate steps aside (onda 2.4).
type operatorOverrideKey struct{}

// WithOperatorOverride returns a ctx that exempts the confirmed-gate. Only the
// HTTP finding-status handlers should mint it; every other caller (retest
// completion, automation, tests driving the low-level setter) stays gated.
func WithOperatorOverride(ctx context.Context) context.Context {
	return context.WithValue(ctx, operatorOverrideKey{}, true)
}

// HasOperatorOverride reports whether ctx carries the human-confirmation mark.
func HasOperatorOverride(ctx context.Context) bool {
	v, _ := ctx.Value(operatorOverrideKey{}).(bool)
	return v
}

// FindingValidation is one row of the append-only validation ledger.
type FindingValidation struct {
	ID        int64
	FindingID int64
	Vulnclass string
	Outcome   string
	Detail    []byte
	CreatedAt time.Time
}

// RecordFindingValidation appends one deterministic validator verdict for a
// finding. It never rewrites history: re-running a probe inserts a second row,
// and the gate considers the whole history (any non-refuted row passes).
func (d *DB) RecordFindingValidation(ctx context.Context, findingID int64, r validators.ProbeResult) error {
	detail, err := json.Marshal(map[string]any{
		"class":    r.Class,
		"stable":   r.Stable,
		"evidence": r.Evidence,
	})
	if err != nil {
		return err
	}
	if _, err := d.ExecContext(ctx,
		`INSERT INTO finding_validations (finding_id, vulnclass, outcome, detail)
		 VALUES ($1, $2, $3, $4::jsonb)`,
		findingID, r.Class, string(r.Outcome), detail); err != nil {
		return err
	}
	return nil
}

// HasPassingValidation reports whether the finding carries at least one
// non-refuted deterministic verdict (confirmed OR inconclusive). Pinned
// semantics (onda 2.4): a refuted-only history is the only one that blocks.
func (d *DB) HasPassingValidation(ctx context.Context, findingID int64) (bool, error) {
	var ok bool
	err := d.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM finding_validations WHERE finding_id=$1 AND outcome <> 'refuted')`,
		findingID).Scan(&ok)
	return ok, err
}

// gateFindingConfirmed implements the confirmed-gate shared by every status
// setter path (low-level SetFindingStatus and SetFindingStatusTx, which the
// WithNotify single/bulk variants route through). It fires only when:
//
//   - the target status is FindingConfirmed,
//   - the finding's vulnclass maps to a deterministic class (MatchClass ok),
//   - no passing validation row exists, and
//   - the ctx carries no operator override.
//
// qer is the *sql.Tx (or *DB) the lock was already taken on.
func gateFindingConfirmed(ctx context.Context, qer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}, id int64, status, vulnclass string) error {
	if status != FindingConfirmed {
		return nil
	}
	if HasOperatorOverride(ctx) {
		return nil
	}
	canon, ok := validators.MatchClass(vulnclass)
	if !ok {
		return nil
	}
	var passing bool
	if err := qer.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM finding_validations WHERE finding_id=$1 AND outcome <> 'refuted')`,
		id).Scan(&passing); err != nil {
		return err
	}
	if passing {
		return nil
	}
	return fmt.Errorf("%w: canonical class %s has no passing deterministic validation", ErrFindingNeedsValidation, canon)
}
