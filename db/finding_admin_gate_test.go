package db

import (
	"errors"
	"testing"
)

// TestFindingAdminSeverityGatePG covers the finding_admin gated writes:
// downgrades (incl. critical -> high) need no verified proof, raises to
// high/critical do, and verification cannot move off verified while
// severity is high/critical. Both gates run on the locked row.
func TestFindingAdminSeverityGatePG(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	ctx := t.Context()

	var fid int64
	if err := d.QueryRow(`
		INSERT INTO findings(vulnclass,name,summary,severity,status,verification_status)
		VALUES ('sqli','gate test','gate test','critical','pending','unverified')
		RETURNING id`).Scan(&fid); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, fid) })

	// Downgrade critical -> high on an unverified finding is allowed.
	if err := d.SetFindingSeverityGated(ctx, fid, SeverityHigh); err != nil {
		t.Fatalf("critical->high downgrade: %v", err)
	}
	// Verification cannot change while severity is high.
	if err := d.ApplyAdminVerification(ctx, fid, VerificationFalsePositive, 0, "checked"); !errors.Is(err, ErrSeverityGate) {
		t.Fatalf("set_verification at high: err=%v, want ErrSeverityGate", err)
	}
	// Raise high -> critical unverified is blocked.
	if err := d.SetFindingSeverityGated(ctx, fid, SeverityCritical); !errors.Is(err, ErrSeverityGate) {
		t.Fatalf("high->critical raise unverified: err=%v, want ErrSeverityGate", err)
	}
	// Downgrade below high, then verification change goes through.
	if err := d.SetFindingSeverityGated(ctx, fid, SeverityMedium); err != nil {
		t.Fatalf("high->medium downgrade: %v", err)
	}
	if err := d.ApplyAdminVerification(ctx, fid, VerificationFalsePositive, 0, "checked"); err != nil {
		t.Fatalf("set_verification at medium: %v", err)
	}
	// Raise medium -> high without verified proof is blocked.
	if err := d.SetFindingSeverityGated(ctx, fid, SeverityHigh); !errors.Is(err, ErrSeverityGate) {
		t.Fatalf("medium->high raise unverified: err=%v, want ErrSeverityGate", err)
	}
	// Verified is never settable through the admin path.
	if err := d.ApplyAdminVerification(ctx, fid, VerificationVerified, 3, "checked"); err == nil {
		t.Fatal("ApplyAdminVerification(verified) succeeded, want error")
	}
}
