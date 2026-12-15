package db

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
)

// A SQL failure while clearing the last assertions must roll back the verdict
// downgrade with the assertion rows, so a verified finding can never be left
// with an empty assertion list and a HTTP 500 response.
func TestReplaceFindingAssertionsAtomicVerdictRollback(t *testing.T) {
	d, fid := retestDB(t)
	if err := d.SetFindingVerification(fid, VerificationVerified, 4, "verified via assertions"); err != nil {
		t.Fatal(err)
	}
	inputs := []FindingAssertionInput{{Role: "proof", Kind: "body_quote", Spec: []byte(`{"quote":"s3cr3t"}`)}}
	if err := d.ReplaceFindingAssertions(t.Context(), fid, inputs); err != nil {
		t.Fatal(err)
	}

	injected := errors.New("injected assertion replacement failure")
	replaceFindingAssertionsTestHook = func(context.Context, *sql.Tx, int64, int) error { return injected }
	t.Cleanup(func() { replaceFindingAssertionsTestHook = nil })

	if err := d.ReplaceFindingAssertions(t.Context(), fid, nil); !errors.Is(err, injected) {
		t.Fatalf("replace err=%v, want %v", err, injected)
	}
	assertions, err := d.ListFindingAssertions(t.Context(), fid)
	if err != nil || len(assertions) != 1 {
		t.Fatalf("assertions after rollback: %d %v", len(assertions), err)
	}
	var status, note string
	if err := d.QueryRow(`SELECT verification_status, verification_note FROM findings WHERE id=$1`, fid).Scan(&status, &note); err != nil {
		t.Fatal(err)
	}
	if status != VerificationVerified || note != "verified via assertions" {
		t.Fatalf("verdict after rollback: status=%s note=%q", status, note)
	}

	replaceFindingAssertionsTestHook = nil
	if err := d.ReplaceFindingAssertions(t.Context(), fid, nil); err != nil {
		t.Fatal(err)
	}
	assertions, err = d.ListFindingAssertions(t.Context(), fid)
	if err != nil || len(assertions) != 0 {
		t.Fatalf("assertions after clear: %d %v", len(assertions), err)
	}
	if err := d.QueryRow(`SELECT verification_status, verification_note FROM findings WHERE id=$1`, fid).Scan(&status, &note); err != nil {
		t.Fatal(err)
	}
	if status != VerificationUnverified || !strings.Contains(note, "assertion spec removed") {
		t.Fatalf("verdict after clear: status=%s note=%q", status, note)
	}
}
