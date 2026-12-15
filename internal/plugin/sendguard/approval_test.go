package sendguard

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestListPendingAndReadPending(t *testing.T) {
	dir := t.TempDir()

	// Empty directory returns no items and no error.
	items, err := ListPending(dir)
	if err != nil {
		t.Fatalf("ListPending on empty dir: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("expected 0 pending items, got %d", len(items))
	}

	now := time.Now()
	older := PendingApproval{
		ID:             "1111111111111111",
		RequestHash:    RequestHash(Request{Method: "GET", URL: "http://localhost:3000/a"}),
		Method:         "GET",
		URL:            "http://localhost:3000/a",
		Purpose:        "verify endpoint A behavior",
		ExpectedResult: "200 OK",
		RiskNotes:      "read-only request",
		Verdict:        Verdict{Allowed: true, Risk: RiskLow},
		CreatedAt:      now.Add(-2 * time.Minute),
		ExpiresAt:      now.Add(8 * time.Minute),
	}
	newer := PendingApproval{
		ID:             "2222222222222222",
		RequestHash:    RequestHash(Request{Method: "POST", URL: "http://localhost:3000/b", Body: []byte(`{"k":"v"}`)}),
		Method:         "POST",
		URL:            "http://localhost:3000/b",
		Body:           `{"k":"v"}`,
		DerivedFrom:    "1765000000-0001",
		ModifiedFields: []string{"body"},
		Purpose:        "verify endpoint B validation",
		ExpectedResult: "400 validation response",
		RiskNotes:      "non-mutating test payload",
		Verdict:        Verdict{Allowed: true, Risk: RiskMedium},
		CreatedAt:      now.Add(-1 * time.Minute),
		ExpiresAt:      now.Add(9 * time.Minute),
	}
	expired := PendingApproval{
		ID:             "3333333333333333",
		RequestHash:    RequestHash(Request{Method: "GET", URL: "http://localhost:3000/expired"}),
		Method:         "GET",
		URL:            "http://localhost:3000/expired",
		Purpose:        "expired request",
		ExpectedResult: "200",
		RiskNotes:      "read-only",
		Verdict:        Verdict{Allowed: true, Risk: RiskLow},
		CreatedAt:      now.Add(-20 * time.Minute),
		ExpiresAt:      now.Add(-10 * time.Minute),
	}
	for _, p := range []PendingApproval{older, newer, expired} {
		if err := SavePending(dir, p); err != nil {
			t.Fatalf("SavePending(%s): %v", p.ID, err)
		}
	}

	items, err = ListPending(dir)
	if err != nil {
		t.Fatalf("ListPending: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected 2 unexpired pending items, got %d: %+v", len(items), items)
	}
	if items[0].ID != newer.ID || items[1].ID != older.ID {
		t.Fatalf("expected newest-first order [%s, %s], got [%s, %s]", newer.ID, older.ID, items[0].ID, items[1].ID)
	}
	if items[0].Method != "POST" || items[0].URL != newer.URL || items[0].Verdict.Risk != RiskMedium || items[0].Purpose != newer.Purpose {
		t.Fatalf("unexpected listed item metadata: %+v", items[0])
	}

	// ReadPending must be strictly read-only and return full details without issuing approval.
	got, err := ReadPending(dir, newer.ID)
	if err != nil {
		t.Fatalf("ReadPending(%s): %v", newer.ID, err)
	}
	if got.ID != newer.ID || got.Body != newer.Body || got.DerivedFrom != newer.DerivedFrom {
		t.Fatalf("unexpected ReadPending result: %+v", got)
	}
	ap, _ := approvedPath(dir, newer.ID)
	if _, err := os.Stat(ap); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ReadPending must not create approved file, stat err=%v", err)
	}

	// ReadPending on expired or unknown IDs returns clear sentinel errors.
	if _, err := ReadPending(dir, expired.ID); !errors.Is(err, ErrApprovalExpired) {
		t.Fatalf("expected ErrApprovalExpired, got %v", err)
	}
	if _, err := ReadPending(dir, "aaaaaaaaaaaaaaaa"); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("expected ErrApprovalNotFound, got %v", err)
	}

	// ApproveInteractive includes expiration / remaining TTL in output.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("APPROVE\n")
	w.Close()
	var promptOut bytes.Buffer
	rec, err := ApproveInteractive(dir, newer.ID, r, &promptOut, false)
	r.Close()
	if err != nil {
		t.Fatalf("ApproveInteractive: %v", err)
	}
	if !strings.Contains(promptOut.String(), "Expires At") || !strings.Contains(promptOut.String(), "remaining:") {
		t.Fatalf("expected expiration and remaining TTL in approval prompt, got:\n%s", promptOut.String())
	}

	// Consuming removes the item from ListPending and ReadPending.
	req := Request{Method: newer.Method, URL: newer.URL, Body: []byte(newer.Body)}
	if err := ConsumeApproved(dir, newer.ID, rec.Token, req); err != nil {
		t.Fatalf("ConsumeApproved: %v", err)
	}
	if _, err := ReadPending(dir, newer.ID); !errors.Is(err, ErrApprovalNotFound) {
		t.Fatalf("consumed approval must not be readable, got %v", err)
	}
	afterItems, err := ListPending(dir)
	if err != nil {
		t.Fatalf("ListPending after consume: %v", err)
	}
	if len(afterItems) != 1 || afterItems[0].ID != older.ID {
		t.Fatalf("expected only older item remaining, got %+v", afterItems)
	}
}

func TestApprovalTamperedPendingHashRejected(t *testing.T) {
	dir := t.TempDir()
	req := Request{Method: "GET", URL: "http://localhost:3000/original"}
	pend := PendingApproval{
		ID:             "4444444444444444",
		RequestHash:    RequestHash(req),
		Method:         "GET",
		URL:            "http://localhost:3000/tampered", // diverges from RequestHash
		Purpose:        "integrity verification test",
		ExpectedResult: "rejected",
		RiskNotes:      "unit test",
		Verdict:        Verdict{Allowed: true, Risk: RiskLow},
		CreatedAt:      time.Now(),
		ExpiresAt:      time.Now().Add(5 * time.Minute),
	}
	if err := SavePending(dir, pend); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("APPROVE\n")
	w.Close()
	defer r.Close()
	if _, err := ApproveInteractive(dir, pend.ID, r, &bytes.Buffer{}, false); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("expected hash mismatch error, got %v", err)
	}
}

func TestConsumeApprovedAtomicSingleUse(t *testing.T) {
	dir := t.TempDir()
	req := Request{Method: "GET", URL: "http://localhost:3000/atomic"}
	pend := PendingApproval{
		ID:             "5555555555555555",
		RequestHash:    RequestHash(req),
		Method:         req.Method,
		URL:            req.URL,
		Purpose:        "verify atomic single-use consumption",
		ExpectedResult: "only one caller succeeds",
		RiskNotes:      "unit test",
		Verdict:        Verdict{Allowed: true, Risk: RiskLow},
		CreatedAt:      time.Now(),
		ExpiresAt:      time.Now().Add(5 * time.Minute),
	}
	if err := SavePending(dir, pend); err != nil {
		t.Fatal(err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteString("APPROVE\n")
	w.Close()
	rec, err := ApproveInteractive(dir, pend.ID, r, &bytes.Buffer{}, false)
	r.Close()
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- ConsumeApproved(dir, pend.ID, rec.Token, req)
		}()
	}
	wg.Wait()
	close(errs)

	successes := 0
	for err := range errs {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("expected exactly 1 successful consume out of %d concurrent callers, got %d", workers, successes)
	}
}
