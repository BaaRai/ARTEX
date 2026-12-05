package db

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/validators"
)

// validationTestFixture creates one finding with the given vulncclass label and
// returns its id; the task is deleted on cleanup.
func validationTestFixture(t *testing.T, d *DB, vulnclass string) int64 {
	t.Helper()
	tk, err := d.CreateTask("validation gate test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(tk.ID) })
	fid, err := d.AddFinding(tk.ID, 0, vulnclass, "gate fixture", SeverityHigh, "summary", "poc", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	return fid
}

// Round-trip: RecordFindingValidation persists the verdict and the ledger's
// passing rule counts any non-refuted row.
func TestFindingValidationRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	fid := validationTestFixture(t, d, "SQL Injection")

	res := validators.ProbeResult{Class: "sqli", Outcome: validators.Confirmed, Stable: true, Evidence: []string{"probe q+\"'\" reacted: status 200->500"}}
	if err := d.RecordFindingValidation(context.Background(), fid, res); err != nil {
		t.Fatal(err)
	}
	ok, err := d.HasPassingValidation(context.Background(), fid)
	if err != nil || !ok {
		t.Fatalf("HasPassingValidation after confirmed = (%t, %v); want (true, nil)", ok, err)
	}
	// Refuted history on top still passes: the earlier confirmed row survives.
	if err := d.RecordFindingValidation(context.Background(), fid, validators.ProbeResult{Class: "sqli", Outcome: validators.Refuted}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := d.HasPassingValidation(context.Background(), fid); !ok {
		t.Fatal("refuted row must not invalidate a prior passing row")
	}
	// Detail carries the evidence for export/report embedding.
	var detail string
	if err := d.QueryRow(`SELECT detail::text FROM finding_validations WHERE finding_id=$1 ORDER BY id LIMIT 1`, fid).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "status 200->500") || !strings.Contains(detail, `"class": "sqli"`) {
		t.Fatalf("detail missing verdict content: %s", detail)
	}
}

// The ledger's passing rule per outcome combination, pinned by onda 2.4.
func TestFindingValidationPassingRule(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	cases := []struct {
		name   string
		rows   []validators.Outcome
		passes bool
	}{
		{"none", nil, false},
		{"only refuted", []validators.Outcome{validators.Refuted}, false},
		{"refuted then confirmed", []validators.Outcome{validators.Refuted, validators.Confirmed}, true},
		{"only inconclusive", []validators.Outcome{validators.Inconclusive}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fid := validationTestFixture(t, d, "XSS")
			for _, o := range c.rows {
				if err := d.RecordFindingValidation(context.Background(), fid, validators.ProbeResult{Class: "xss", Outcome: o}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := d.HasPassingValidation(context.Background(), fid)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.passes {
				t.Fatalf("HasPassingValidation = %t; want %t", got, c.passes)
			}
		})
	}
}

// The confirmed-gate: marking a top-5-class finding confirmed requires either
// a passing deterministic validation or the operator override. Other classes
// and other statuses flow through untouched.
func TestGateConfirmedNeedsValidation(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	ctx := context.Background()

	t.Run("blocked without any validation", func(t *testing.T) {
		fid := validationTestFixture(t, d, "XSS")
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err == nil {
			t.Fatal("confirmed without validation must fail")
		} else if !strings.Contains(err.Error(), "xss") {
			t.Fatalf("error must name the canonical class: %v", err)
		}
		if _, found, _, err := d.SetFindingStatusWithNotify(ctx, fid, FindingConfirmed); err == nil || !found {
			t.Fatalf("notify path must fail too: found=%v err=%v", found, err)
		}
	})

	t.Run("blocked when history is refuted only", func(t *testing.T) {
		fid := validationTestFixture(t, d, "SSRF")
		if err := d.RecordFindingValidation(ctx, fid, validators.ProbeResult{Class: "ssrf", Outcome: validators.Refuted}); err != nil {
			t.Fatal(err)
		}
		if _, err := d.SetFindingStatus(fid, FindingConfirmed); err == nil {
			t.Fatal("refuted-only history must still block")
		}
	})

	for name, outcome := range map[string]validators.Outcome{
		"passes with confirmed row":    validators.Confirmed,
		"passes with inconclusive row": validators.Inconclusive,
	} {
		t.Run(name, func(t *testing.T) {
			fid := validationTestFixture(t, d, "Path Traversal")
			if err := d.RecordFindingValidation(ctx, fid, validators.ProbeResult{Class: "traversal", Outcome: outcome}); err != nil {
				t.Fatal(err)
			}
			if n, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil || n != 1 {
				t.Fatalf("SetFindingStatus: n=%d err=%v", n, err)
			}
		})
	}

	t.Run("passes with operator override", func(t *testing.T) {
		fid := validationTestFixture(t, d, "SQL Injection")
		octx := WithOperatorOverride(context.Background())
		tx, err := d.BeginTx(octx, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, found, changed, _, err := SetFindingStatusTx(octx, tx, fid, FindingConfirmed)
		if err != nil {
			tx.Rollback()
			t.Fatalf("override must exempt the gate: %v", err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if !found || !changed {
			t.Fatalf("found=%v changed=%v", found, changed)
		}
	})

	t.Run("unmapped class flows through", func(t *testing.T) {
		// Onda 7 repoint: "IDOR" used to be the unmapped exemplar; the wave maps
		// it to access_control, so the exemplar moves to CSRF (still no verifier).
		fid := validationTestFixture(t, d, "CSRF")
		if n, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil || n != 1 {
			t.Fatalf("unmapped class must skip the gate: n=%d err=%v", n, err)
		}
	})

	t.Run("non-confirmed statuses never gate", func(t *testing.T) {
		fid := validationTestFixture(t, d, "XSS")
		for _, st := range []string{FindingPending, FindingFixed, FindingFalsePositive} {
			if n, err := d.SetFindingStatus(fid, st); err != nil || n != 1 {
				t.Fatalf("status %q: n=%d err=%v", st, n, err)
			}
		}
	})
}
