package db

import (
	"context"
	"database/sql"
	"errors"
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

// ValidVerificationStatus reports whether s is a known verification state.
func ValidVerificationStatus(s string) bool {
	switch s {
	case VerificationVerified, VerificationUnverified, VerificationBlocked,
		VerificationNotAssessed, VerificationFalsePositive:
		return true
	}
	return false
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

// ErrSeverityGate is returned by the finding_admin gated writes when the
// change would leave (or raise) a high/critical finding without verified
// proof. Downgrades are always allowed, including critical -> high on an
// unverified finding.
var ErrSeverityGate = errors.New("severity gate")

// lockFindingTaskArchiveTx acquires the owning task's archive lock inside
// tx and re-reads its archive state (LockTaskEvidenceTx), rejecting a
// finding_admin metadata write while an archive snapshot is in progress:
// the snapshot may already hold the old value, compaction deletes the live
// rows, and restore would silently discard the acknowledged update. The
// task row is locked before the finding row, matching archive queueing and
// compaction, so the write either commits before the archive is queued
// (and is captured by its snapshot) or is rejected once it is. A failed
// archive keeps the live rows authoritative, so writes are allowed again.
// field names the metadata being written, for the error message.
func lockFindingTaskArchiveTx(ctx context.Context, tx *sql.Tx, findingID int64, field string) error {
	var taskID sql.NullInt64
	err := tx.QueryRowContext(ctx, `SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrFindingNotFound
	}
	if err != nil {
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		if errors.Is(err, ErrTaskArchiveState) {
			return fmt.Errorf("%w: a finding's %s cannot change while its task is being archived", err, field)
		}
		return err
	}
	return nil
}

// SetFindingSeverityGated is SetFindingSeverity with the finding_admin
// severity gate enforced on the locked row: raising severity to high or
// critical requires verification_status=verified at write time, so a
// concurrent set_verification cannot slip between the caller's read and
// this write and leave the finding high and unverified. Non-raises
// (downgrades, same level) never need verified proof. The write is
// rejected while the owning task is being archived (see
// lockFindingTaskArchiveTx).
func (d *DB) SetFindingSeverityGated(ctx context.Context, id int64, severity string) error {
	if !ValidSeverity(severity) {
		return fmt.Errorf("invalid severity %q", severity)
	}
	return d.withTx(ctx, func(tx *sql.Tx) error {
		if err := lockFindingTaskArchiveTx(ctx, tx, id, "severity"); err != nil {
			return err
		}
		var current, verification string
		var nodeID sql.NullInt64
		err := tx.QueryRowContext(ctx, `SELECT severity,verification_status,node_id FROM findings WHERE id=$1 FOR UPDATE`, id).
			Scan(&current, &verification, &nodeID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		if err != nil {
			return err
		}
		if (severity == SeverityHigh || severity == SeverityCritical) &&
			SeverityRank(severity) > SeverityRank(current) &&
			verification != VerificationVerified {
			return fmt.Errorf("%w: cannot raise severity from %s to %s on an unverified finding (verification=%s); high/critical requires verified proof — actual PII/auth-bypass/RCE/extraction data quoted verbatim from bound traffic via update_finding_report", ErrSeverityGate, NormalizeSeverity(current), severity, verification)
		}
		return setFindingColTx(ctx, tx, id, nodeID, "severity", severity)
	})
}

// ApplyAdminVerification records a non-verified verification state for the
// finding_admin tool through the same transactional lifecycle as a report
// save (ApplyReportVerification): unsettled clean-room runs are superseded
// and RSI lessons are synchronized in the same transaction, instead of the
// bare row update in SetFindingVerification. The severity gate is checked
// on the locked row: while severity is high or critical the verification
// state cannot be moved off verified — downgrade severity first. Verified
// itself is never settable here; it only comes from the evidence-checked
// report path. The write is rejected while the owning task is being
// archived (see lockFindingTaskArchiveTx), inside the same transaction.
func (d *DB) ApplyAdminVerification(ctx context.Context, findingID int64, status string, poe int, note string) error {
	if status == VerificationVerified {
		return fmt.Errorf("verified cannot be set directly; use update_finding_report with poe_level>=3 and exact evidence_quotes from bound proof traffic")
	}
	_, err := d.applyReportVerification(ctx, findingID, nil, status, poe, note, nil, func(current *DBFinding) error {
		if sev := NormalizeSeverity(current.Severity); sev == SeverityHigh || sev == SeverityCritical {
			return fmt.Errorf("%w: finding is %s; downgrade severity below high before setting verification to %s", ErrSeverityGate, sev, status)
		}
		return nil
	}, true)
	return err
}
