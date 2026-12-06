package db

import (
	"context"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

// T4 (onda 5.3) pins: operator-provided assessment guidance per task —
// round-trip with sealed known_creds, single-row upsert semantics, cascade on
// task delete, and the deterministic Brief() renderer.

func assessmentTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	return d
}

func assessmentFull() Assessment {
	return Assessment{
		RiskAreas: "core payment path",
		AvoidLists: []AvoidItem{
			{Kind: "window", Value: "Fri 02:00-04:00", Note: "batch window"},
		},
		KnownCreds: []CredItem{
			{Role: "admin", Username: "svc_admin", Note: "token tok_live_9f3x"},
		},
		PriorFindings: []PriorItem{
			{ID: "F-12", Severity: "high", Note: "IDOR on /orders"},
		},
		APISpecs: []SpecItem{
			{Name: "orders-openapi", Location: "docs/specs/orders.yaml"},
		},
		SpecsNotes: "specs live in repo",
	}
}

const assessmentGolden = `## ASSESSMENT GUIDANCE (operator-provided; constraints are binding)
### Risk areas
core payment path
### Do-not-touch (avoid-list)
- [window] Fri 02:00-04:00 — batch window
### Known credentials
- admin / svc_admin — token tok_live_9f3x
### Prior findings
- F-12 (high): IDOR on /orders
### Specs / API docs
- orders-openapi: docs/specs/orders.yaml
### Notes
specs live in repo
`

func TestTaskAssessmentRoundTrip(t *testing.T) {
	d := assessmentTestDB(t)
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	task, err := d.CreateTaskWithOptions("assessment rt", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	ctx := context.Background()

	a := assessmentFull()
	if err := d.UpsertTaskAssessment(ctx, task.ID, a); err != nil {
		t.Fatal(err)
	}
	got, found, err := d.GetTaskAssessment(ctx, task.ID)
	if err != nil || !found || got == nil {
		t.Fatalf("get after upsert: found=%v err=%v", found, err)
	}
	if !reflect.DeepEqual(*got, a) {
		t.Fatalf("round trip mismatch:\n got=%+v\nwant=%+v", *got, a)
	}

	// The credential note must be sealed at rest: raw SQL never sees the token.
	var raw string
	if err := d.QueryRow(`SELECT known_creds::text FROM task_assessments WHERE task_id=$1`, task.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "tok_live_9f3x") {
		t.Fatalf("known_creds leaked plaintext at rest: %s", raw)
	}

	// Upsert twice -> still one row, updated_at strictly advances.
	b := a
	b.RiskAreas = "core payment path + ledger reconciliation"
	if err := d.UpsertTaskAssessment(ctx, task.ID, b); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_assessments WHERE task_id=$1`, task.ID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows after 2 upserts = %d (err %v), want 1", n, err)
	}
	var updatedAt1 time.Time
	if err := d.QueryRow(`SELECT updated_at FROM task_assessments WHERE task_id=$1`, task.ID).Scan(&updatedAt1); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if err := d.UpsertTaskAssessment(ctx, task.ID, b); err != nil {
		t.Fatal(err)
	}
	var updatedAt2 time.Time
	if err := d.QueryRow(`SELECT updated_at FROM task_assessments WHERE task_id=$1`, task.ID).Scan(&updatedAt2); err != nil {
		t.Fatal(err)
	}
	if !updatedAt2.After(updatedAt1) {
		t.Fatalf("updated_at did not advance: %v then %v", updatedAt1, updatedAt2)
	}

	// Task deleted -> the row cascades away.
	if err := d.DeleteTask(task.ID); err != nil {
		t.Fatal(err)
	}
	got, found, err = d.GetTaskAssessment(ctx, task.ID)
	if err != nil || found || got != nil {
		t.Fatalf("after cascade: found=%v got=%+v err=%v", found, got, err)
	}
}

func TestTaskAssessmentMissingAndBadKind(t *testing.T) {
	d := assessmentTestDB(t)
	t.Setenv(secretKeyEnv, base64.StdEncoding.EncodeToString(testSecretKey))
	if err := d.InitSecrets(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	// A task without an assessment: (nil, false, nil) — absence is data, not error.
	task, err := d.CreateTaskWithOptions("assessment missing", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if got, found, err := d.GetTaskAssessment(ctx, task.ID); err != nil || found || got != nil {
		t.Fatalf("missing assessment = %+v, %v, %v", got, found, err)
	}

	// Bad avoid kind is refused.
	bad := Assessment{AvoidLists: []AvoidItem{{Kind: "banana", Value: "x"}}}
	if err := d.UpsertTaskAssessment(ctx, task.ID, bad); err == nil {
		t.Fatal("bad avoid kind accepted")
	} else if !errors.Is(err, ErrBadAvoidKind) {
		t.Fatalf("err = %v, want ErrBadAvoidKind", err)
	}
	// Refused upsert left nothing behind.
	if _, found, _ := d.GetTaskAssessment(ctx, task.ID); found {
		t.Fatal("refused upsert stored a row")
	}
}

func TestAssessmentBrief(t *testing.T) {
	full := assessmentFull().Brief()
	if full != assessmentGolden {
		t.Fatalf("golden mismatch:\n---- got ----\n%s---- want ----\n%s", full, assessmentGolden)
	}
	if got := (Assessment{}).Brief(); got != "" {
		t.Fatalf("zero assessment brief = %q, want empty", got)
	}
	// Two calls -> identical bytes.
	if assessmentFull().Brief() != full {
		t.Fatal("brief not deterministic")
	}

	// Optional parts drop cleanly when empty; items with empty primaries drop too.
	partial := Assessment{
		AvoidLists:    []AvoidItem{{Kind: "ip", Value: "10.0.0.5"}, {Value: "no-kind-primary"}},
		KnownCreds:    []CredItem{{Role: "viewer"}},
		PriorFindings: []PriorItem{{ID: "F-1"}},
		APISpecs:      []SpecItem{{Name: "spec-a"}},
	}
	got := partial.Brief()
	want := `## ASSESSMENT GUIDANCE (operator-provided; constraints are binding)
### Do-not-touch (avoid-list)
- [ip] 10.0.0.5
### Known credentials
- viewer
### Prior findings
- F-1
### Specs / API docs
- spec-a
`
	if got != want {
		t.Fatalf("partial brief:\n---- got ----\n%s---- want ----\n%s", got, want)
	}

	// Unicode/newlines inside notes survive as-is.
	u := Assessment{KnownCreds: []CredItem{{Role: "rôle", Username: "uñique", Note: "emoji 🎯 e\nquebra"}}}
	if ub := u.Brief(); !strings.Contains(ub, "- rôle / uñique — emoji 🎯 e\nquebra") {
		t.Fatalf("unicode note mangled:\n%s", ub)
	}

	// Over 8KB: capped with the truncation marker.
	var many []AvoidItem
	for i := 0; i < 400; i++ {
		many = append(many, AvoidItem{Kind: "endpoint", Value: "/api/v1/resource/" + strings.Repeat("x", 40), Note: strings.Repeat("nota ", 12)})
	}
	big := Assessment{RiskAreas: strings.Repeat("área ", 900), AvoidLists: many}.Brief()
	if len(big) > 8192 {
		t.Fatalf("brief too long: %d bytes", len(big))
	}
	if !strings.HasSuffix(big, "\n_(truncated)_") {
		t.Fatalf("missing truncation suffix, tail = %q", big[max(0, len(big)-40):])
	}
}
