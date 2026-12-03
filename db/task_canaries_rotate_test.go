package db

import (
	"context"
	"strings"
	"testing"
)

// TestTaskCanaryRotateRotatesTokenAndHook covers the rotation contract: a
// fresh token distinct from the previous one, one version bump on the SAME
// hook row (still enabled), the new token sealed into the hook source (old
// token gone), and the immutable version history carrying the new revision.
func TestTaskCanaryRotateRotatesTokenAndHook(t *testing.T) {
	ctx := context.Background()
	d, a, _ := openCanaryTasks(t)

	// Rotating a task without a planted canary fails.
	if _, err := d.RotateTaskCanary(ctx, a.ID); err == nil {
		t.Fatal("RotateTaskCanary(no canary): err = nil, want error")
	}

	tokOld, _, err := d.EnsureTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatalf("EnsureTaskCanary: %v", err)
	}
	hidOld, verBefore, _ := canaryHookState(t, d, a.ID)

	tokNew, err := d.RotateTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatalf("RotateTaskCanary: %v", err)
	}
	if !canaryTokenRe.MatchString(tokNew) || tokNew == tokOld {
		t.Fatalf("rotated token = %q (old %q), want fresh ^axc-[0-9a-f]{16}$", tokNew, tokOld)
	}

	got, ok, err := d.TaskCanaryToken(ctx, a.ID)
	if err != nil || !ok || got != tokNew {
		t.Fatalf("TaskCanaryToken after rotate = (%q, %v, %v), want (%q, true, nil)", got, ok, err, tokNew)
	}

	hidNew, verAfter, enabledAfter := canaryHookState(t, d, a.ID)
	if hidNew != hidOld {
		t.Fatalf("rotation replaced the hook row: %d -> %d", hidOld, hidNew)
	}
	if verAfter != verBefore+1 {
		t.Fatalf("hook version = %d, want %d (+1 bump, same row)", verAfter, verBefore+1)
	}
	if !enabledAfter {
		t.Fatal("rotation disabled the hook")
	}

	h, err := d.GetTrafficTamperHook(hidNew)
	if err != nil {
		t.Fatalf("GetTrafficTamperHook: %v", err)
	}
	if !strings.Contains(h.Source, tokNew) || strings.Contains(h.Source, tokOld) {
		t.Fatalf("hook source after rotate: has new=%v has old=%v, want new token only",
			strings.Contains(h.Source, tokNew), strings.Contains(h.Source, tokOld))
	}

	vers, err := d.ListTrafficTamperHookVersions(hidNew)
	if err != nil {
		t.Fatalf("ListTrafficTamperHookVersions: %v", err)
	}
	if len(vers) < 2 {
		t.Fatalf("hook version history = %d rows, want >= 2", len(vers))
	}
	if vers[0].Version != verAfter || !strings.Contains(vers[0].Source, tokNew) {
		t.Fatalf("top revision v%d does not carry the new token", vers[0].Version)
	}
}

// TestTaskCanaryRotateOnlyMarksNewToken pins the FP semantics across a
// rotation: evidence quoting the pre-rotation token stops counting, while
// evidence quoting the post-rotation token still gets marked.
func TestTaskCanaryRotateOnlyMarksNewToken(t *testing.T) {
	ctx := context.Background()
	d, a, _ := openCanaryTasks(t)

	tokOld, _, err := d.EnsureTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatalf("EnsureTaskCanary: %v", err)
	}
	tokNew, err := d.RotateTaskCanary(ctx, a.ID)
	if err != nil {
		t.Fatalf("RotateTaskCanary: %v", err)
	}

	store := d.Exploration(a.ExplorationID)
	record := func(summary string) int64 {
		t.Helper()
		rec, err := store.RecordFinding(ctx, RecordFindingInput{
			TaskID:    a.ID,
			VulnClass: "xss",
			Name:      "rotate probe",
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
	marked := func(findingID int64) bool {
		t.Helper()
		var m bool
		if err := d.QueryRow(`SELECT canary_matched FROM findings WHERE id=$1`, findingID).Scan(&m); err != nil {
			t.Fatalf("read canary_matched: %v", err)
		}
		return m
	}

	if m := marked(record("reflects the pre-rotate token " + tokOld)); m {
		t.Error("finding quoting the OLD token is marked after rotation, want false")
	}
	if !marked(record("reflects the post-rotate token " + tokNew)) {
		t.Error("finding quoting the NEW token is not marked after rotation, want true")
	}
	if m := marked(record("plain reflection, no token")); m {
		t.Error("plain finding marked, want false")
	}
}

// canaryHookState reads the canary hook row of one task.
func canaryHookState(t *testing.T, d *DB, taskID int64) (id int64, version int, enabled bool) {
	t.Helper()
	name := CanaryHookName(taskID)
	if err := d.QueryRow(`SELECT id, version, enabled FROM traffic_tamper_hooks WHERE name=$1`, name).
		Scan(&id, &version, &enabled); err != nil {
		t.Fatalf("canary hook row %s: %v", name, err)
	}
	return id, version, enabled
}
