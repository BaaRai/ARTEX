package db

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

var canaryTokenRe = regexp.MustCompile(`^axc-[0-9a-f]{16}$`)

// openCanaryTasks opens the test database, clears leftover canary fixtures and
// creates two tasks that are removed (cascade) afterwards.
func openCanaryTasks(t *testing.T) (*DB, *Task, *Task) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	clean := func() {
		_, _ = d.Exec(`DELETE FROM traffic_tamper_hooks WHERE name LIKE 'canary-task-%'`)
		_, _ = d.Exec(`DELETE FROM task_canaries WHERE task_id IN (SELECT id FROM tasks WHERE name LIKE 't-canary-%')`)
	}
	clean()
	t.Cleanup(func() { clean(); _ = d.Close() })
	a, err := d.CreateTaskWithOptions("t-canary-a", "canary fixture A", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.CreateTaskWithOptions("t-canary-b", "canary fixture B", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(a.ID)
		_ = d.DeleteTask(b.ID)
	})
	return d, a, b
}

func TestTaskCanaryEnsureIdempotentAndDistinct(t *testing.T) {
	ctx := context.Background()
	d, a, b := openCanaryTasks(t)

	// Before anything is planted: not found.
	if _, ok, err := d.TaskCanaryToken(ctx, b.ID); err != nil || ok {
		t.Fatalf("TaskCanaryToken(before) = (_, %v, %v), want (_, false, nil)", ok, err)
	}

	tokA, created, err := d.EnsureTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatalf("EnsureTaskCanary(first): %v", err)
	}
	if !created {
		t.Fatal("EnsureTaskCanary(first): created = false, want true")
	}
	if !canaryTokenRe.MatchString(tokA) {
		t.Fatalf("token = %q, want ^axc-[0-9a-f]{16}$", tokA)
	}

	// Second call: same token, created=false.
	tokA2, created2, err := d.EnsureTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatalf("EnsureTaskCanary(second): %v", err)
	}
	if tokA2 != tokA || created2 {
		t.Fatalf("second call = (%q, %v), want (%q, false)", tokA2, created2, tokA)
	}

	// The other task gets its own distinct token.
	tokB, createdB, err := d.EnsureTaskCanary(ctx, b.ID)
	if err != nil || !createdB || tokB == tokA {
		t.Fatalf("EnsureTaskCanary(b) = (%q, %v, %v), want a distinct new token", tokB, createdB, err)
	}

	// Token lookup round-trip.
	tokQ, ok, err := d.TaskCanaryToken(ctx, a.ID)
	if err != nil || !ok || tokQ != tokA {
		t.Fatalf("TaskCanaryToken(a) = (%q, %v, %v), want (%q, true, nil)", tokQ, ok, err, tokA)
	}

	// Hook row: present, enabled, response phase, html matcher.
	name := fmt.Sprintf("canary-task-%d", a.ID)
	var hid int64
	var enabled bool
	var phase string
	var priority int
	if err := d.QueryRow(`SELECT id, enabled, phase, priority FROM traffic_tamper_hooks WHERE name=$1`, name).
		Scan(&hid, &enabled, &phase, &priority); err != nil {
		t.Fatalf("canary hook row: %v", err)
	}
	if !enabled || phase != "response" || priority != 500 {
		t.Fatalf("hook = (enabled=%v phase=%q priority=%d), want (true, \"response\", 500)", enabled, phase, priority)
	}
	h, err := d.GetTrafficTamperHook(hid)
	if err != nil {
		t.Fatalf("GetTrafficTamperHook: %v", err)
	}
	m := string(h.Matchers)
	if !strings.Contains(m, "resp_headers") || !strings.Contains(m, "content-type") {
		t.Fatalf("hook matchers = %s, want resp_headers/content-type matcher", m)
	}
	if !strings.Contains(h.Source, tokA) {
		t.Fatal("hook source does not embed the task token")
	}
}

// EnsureTaskCanary runs on every bundle build: it must not re-enable a hook the
// operator switched off. Deleting the task removes its hook too (no FK
// cascades it, and a leftover keeps planting the token on the shared proxy).
func TestTaskCanaryKeepsOperatorToggleAndDiesWithTask(t *testing.T) {
	ctx := context.Background()
	d, a, _ := openCanaryTasks(t)
	if _, _, err := d.EnsureTaskCanary(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	var hid int64
	if err := d.QueryRow(`SELECT id FROM traffic_tamper_hooks WHERE name=$1`, CanaryHookName(a.ID)).Scan(&hid); err != nil {
		t.Fatal(err)
	}
	if err := d.ToggleTrafficTamperHook(hid, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.EnsureTaskCanary(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := d.QueryRow(`SELECT enabled FROM traffic_tamper_hooks WHERE id=$1`, hid).Scan(&enabled); err != nil || enabled {
		t.Fatalf("operator-disabled canary hook: enabled=%v err=%v; want it left disabled", enabled, err)
	}
	if err := d.DeleteTask(a.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM traffic_tamper_hooks WHERE name=$1`, CanaryHookName(a.ID)).Scan(&n); err != nil || n != 0 {
		t.Fatalf("deleted task left %d canary hook rows (err %v)", n, err)
	}
}

func TestTaskCanaryRecordFindingMarksMatch(t *testing.T) {
	ctx := context.Background()
	d, a, b := openCanaryTasks(t)
	tokA, _, err := d.EnsureTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	tokB, _, err := d.EnsureTaskCanary(ctx, b.ID)
	if err != nil {
		t.Fatal(err)
	}

	store := d.Exploration(a.ExplorationID)
	record := func(t *testing.T, summary string) int64 {
		t.Helper()
		rec, err := store.RecordFinding(ctx, RecordFindingInput{
			TaskID:    a.ID,
			VulnClass: "xss",
			Name:      "canary probe",
			Severity:  "Low",
			Summary:   summary,
			Evidence:  "curl -s http://target/ | grep axc-",
			Worker:    "tester",
		})
		if err != nil {
			t.Fatalf("RecordFinding: %v", err)
		}
		return rec.FindingID
	}
	assertMarked := func(t *testing.T, findingID int64, marked bool, label string) {
		t.Helper()
		var got bool
		if err := d.QueryRow(`SELECT canary_matched FROM findings WHERE id=$1`, findingID).Scan(&got); err != nil {
			t.Fatalf("read canary_matched: %v", err)
		}
		if got != marked {
			t.Fatalf("%s: canary_matched = %v, want %v", label, got, marked)
		}
	}

	ownID := record(t, "reflected at /p token "+tokA+" echoed")
	assertMarked(t, ownID, true, "own-token finding")
	plainID := record(t, "ordinary reflection, no token at all")
	assertMarked(t, plainID, false, "plain finding")
	foreignID := record(t, "quotes the OTHER task's token "+tokB)
	assertMarked(t, foreignID, false, "foreign-token finding")
}
