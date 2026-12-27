package db

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// injectableByCue reports whether the gated injection selection for a task
// contains a lesson with the given cue, and returns that lesson.
func injectableByCue(t *testing.T, d *DB, ctx context.Context, taskID int64, cue string) (Lesson, bool) {
	t.Helper()
	ls, err := d.TaskLessonsForInjection(ctx, taskID, 50)
	if err != nil {
		t.Fatalf("TaskLessonsForInjection: %v", err)
	}
	for _, l := range ls {
		if l.Cue == cue {
			return l, true
		}
	}
	return Lesson{}, false
}

// lessonStatusByCue returns the status of the single rsi_lessons row with this
// cue, and whether a row exists. The test gives each cue a unique stamp so one
// row per cue is expected.
func lessonStatusByCue(t *testing.T, d *DB, cue string) (string, bool) {
	t.Helper()
	var status string
	err := d.QueryRow(`SELECT status FROM rsi_lessons WHERE cue=$1`, cue).Scan(&status)
	if err != nil {
		return "", false
	}
	return status, true
}

// TestReclassifyFindingWithdrawsStaleLessonAndGroundsNew is #5: reclassifying a
// confirmed finding's vulnclass (xss -> sqli) must re-extract its lesson so the
// stale "Confirmed xss" positive is withdrawn and retired and a fresh,
// injectable "Confirmed sqli" takes its place. Before the fix PatchFinding
// re-extracted only on a status change, so a pure reclassification left the
// wrong lesson live and injectable (it never re-extracted), and even a forced
// re-extraction left the stale positive behind (the Confirmed branch retracted
// only negatives).
//
// Twin: edits that do not change the lesson's cue/action — a report_state-only
// patch, and a vulnclass patch that sets the same value — must leave the
// existing lesson injectable and unretired, proving the withdrawal fires on a
// real reclassification and not on every patch.
func TestReclassifyFindingWithdrawsStaleLessonAndGroundsNew(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	t.Setenv("ARTEX_RSI_LESSONS_ENABLED", "1")
	ctx := context.Background()
	stamp := time.Now().UnixNano()

	task, err := d.CreateTask(fmt.Sprintf("reclass-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.DeleteTask(task.ID) })

	oldCue := fmt.Sprintf("xss-%d", stamp)
	newCue := fmt.Sprintf("sqli-%d", stamp)
	summary := "stored payload in profile name"
	twinCue := fmt.Sprintf("ssrf-%d", stamp)
	twinSummary := "fetch of attacker url from webhook field"
	t.Cleanup(func() {
		cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue IN ($1,$2,$3)`, oldCue, newCue, twinCue)
	})

	// Subject finding: confirmed, classified xss.
	var findingID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'n',$3,'high','confirmed') RETURNING id`, task.ID, oldCue, summary).Scan(&findingID); err != nil {
		t.Fatalf("insert subject finding: %v", err)
	}
	// Twin finding: a second confirmed finding whose lesson must stay put.
	var twinID int64
	if err := d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,'n',$3,'high','confirmed') RETURNING id`, task.ID, twinCue, twinSummary).Scan(&twinID); err != nil {
		t.Fatalf("insert twin finding: %v", err)
	}

	if _, err := d.ExtractLessonsForTask(ctx, task.ID); err != nil {
		t.Fatalf("initial extract: %v", err)
	}

	// After extraction: a positive "Confirmed xss: <summary>" lesson, injectable.
	wantOldAction := "Confirmed " + oldCue + ": " + summary
	l, ok := injectableByCue(t, d, ctx, task.ID, oldCue)
	if !ok {
		t.Fatalf("after extraction the %q lesson was not injectable", oldCue)
	}
	if l.Kind != "positive" {
		t.Fatalf("subject lesson kind=%q, want %q", l.Kind, "positive")
	}
	if l.Action != wantOldAction {
		t.Fatalf("subject lesson action=%q, want %q", l.Action, wantOldAction)
	}
	if _, ok := injectableByCue(t, d, ctx, task.ID, newCue); ok {
		t.Fatalf("%q lesson existed before reclassification", newCue)
	}
	twinAction := "Confirmed " + twinCue + ": " + twinSummary
	if tl, ok := injectableByCue(t, d, ctx, task.ID, twinCue); !ok || tl.Action != twinAction {
		t.Fatalf("twin lesson missing or wrong before reclassification: ok=%v action=%q want %q", ok, tl.Action, twinAction)
	}

	// Reclassify vulnclass xss -> sqli, status unchanged.
	if _, found, _, err := d.PatchFinding(ctx, findingID, FindingPatch{VulnClass: &newCue}); err != nil || !found {
		t.Fatalf("reclassify: found=%v err=%v", found, err)
	}

	// The new classification's lesson is injectable with the restamped action.
	wantNewAction := "Confirmed " + newCue + ": " + summary
	nl, ok := injectableByCue(t, d, ctx, task.ID, newCue)
	if !ok {
		t.Fatalf("reclassification produced no injectable %q lesson (re-extraction missing)", newCue)
	}
	if nl.Kind != "positive" || nl.Action != wantNewAction {
		t.Fatalf("new lesson kind=%q action=%q, want positive / %q", nl.Kind, nl.Action, wantNewAction)
	}
	// The stale lesson is no longer injectable and has been retired (its only
	// finding evidence was withdrawn).
	if _, ok := injectableByCue(t, d, ctx, task.ID, oldCue); ok {
		t.Fatalf("stale %q lesson is still injectable after reclassification", oldCue)
	}
	if st, ok := lessonStatusByCue(t, d, oldCue); !ok || st != "retired" {
		t.Fatalf("stale %q lesson status=%q exists=%v, want retired", oldCue, st, ok)
	}

	// Twin is untouched by the subject's reclassification.
	if tl, ok := injectableByCue(t, d, ctx, task.ID, twinCue); !ok || tl.Action != twinAction {
		t.Fatalf("twin lesson disturbed by reclassification: ok=%v action=%q", ok, tl.Action)
	}

	// Twin edit 1: a report_state-only patch is not a lesson field; the twin
	// lesson must stay injectable and unretired.
	reportState := "triaged"
	if _, found, _, err := d.PatchFinding(ctx, twinID, FindingPatch{ReportState: &reportState}); err != nil || !found {
		t.Fatalf("twin report_state patch: found=%v err=%v", found, err)
	}
	if tl, ok := injectableByCue(t, d, ctx, task.ID, twinCue); !ok || tl.Action != twinAction {
		t.Fatalf("report_state patch disturbed the twin lesson: ok=%v action=%q", ok, tl.Action)
	}
	if st, _ := lessonStatusByCue(t, d, twinCue); st == "retired" {
		t.Fatalf("report_state patch retired the twin lesson")
	}

	// Twin edit 2: a vulnclass patch that sets the SAME value is a no-op; the
	// change detector must not re-extract and must not disturb the lesson.
	if _, found, _, err := d.PatchFinding(ctx, twinID, FindingPatch{VulnClass: &twinCue}); err != nil || !found {
		t.Fatalf("twin same-value vulnclass patch: found=%v err=%v", found, err)
	}
	if tl, ok := injectableByCue(t, d, ctx, task.ID, twinCue); !ok || tl.Action != twinAction {
		t.Fatalf("same-value vulnclass patch disturbed the twin lesson: ok=%v action=%q", ok, tl.Action)
	}
	if st, _ := lessonStatusByCue(t, d, twinCue); st == "retired" {
		t.Fatalf("same-value vulnclass patch retired the twin lesson")
	}
}
