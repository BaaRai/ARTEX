package db

import (
	"fmt"
	"testing"
	"time"
)

// groundedTask creates a task and one confirmed finding with a unique vulnclass
// and summary (so extraction produces a lesson with its own dedupe key, not one
// shared with other tests), runs lesson extraction, and returns the task id, the
// finding id, and the lesson's cue (== the unique vulnclass). After this the
// lesson rests on exactly one live finding-evidence row grounded at the
// finding's current evidence_version (0).
func groundedTask(t *testing.T, d *DB, tag string) (taskID, findingID int64, cue string) {
	t.Helper()
	stamp := time.Now().UnixNano()
	cue = fmt.Sprintf("vc-%s-%d", tag, stamp)
	task, err := d.CreateTaskWithOptions("rsi reground "+tag, "goal", TaskCreateOptions{
		Name: fmt.Sprintf("rsi-rg-%s-%d", tag, stamp)})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { cleanupErr(t, "rg task "+tag, d.DeleteTask(task.ID)) })
	if err := d.QueryRow(`
		INSERT INTO findings(task_id,vulnclass,name,summary,severity,status)
		VALUES ($1,$2,$3,$4,'high','confirmed') RETURNING id`,
		task.ID, cue, "n-"+cue, "sum-"+cue).Scan(&findingID); err != nil {
		t.Fatalf("insert finding: %v", err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM findings WHERE id=$1`, findingID) })
	if _, err := d.ExtractLessonsForTask(t.Context(), task.ID); err != nil {
		t.Fatalf("extract: %v", err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE cue=$1`, cue) })
	return task.ID, findingID, cue
}

func groundedVersionOf(t *testing.T, d *DB, findingID int64) int64 {
	t.Helper()
	var v int64
	if err := d.QueryRow(`SELECT grounded_evidence_version FROM rsi_lesson_evidence
		WHERE source_kind='finding' AND source_id=$1 AND withdrawn_at IS NULL`, findingID).Scan(&v); err != nil {
		t.Fatalf("read grounded version: %v", err)
	}
	return v
}

func lessonStatus(t *testing.T, d *DB, cue string) string {
	t.Helper()
	var s string
	if err := d.QueryRow(`SELECT status FROM rsi_lessons WHERE cue=$1`, cue).Scan(&s); err != nil {
		t.Fatalf("read lesson status: %v", err)
	}
	return s
}

// taskSeesLesson reports whether a lesson with the given cue is selected for
// INJECTION (gated path), which is what the freshness and provenance tests
// assert. Operator-read visibility is covered separately by the scope tests
// that call TaskLessons directly.
func taskSeesLesson(t *testing.T, d *DB, taskID int64, cue string) bool {
	t.Helper()
	ls, err := d.TaskLessonsForInjection(t.Context(), taskID, 50)
	if err != nil {
		t.Fatalf("TaskLessonsForInjection: %v", err)
	}
	for _, l := range ls {
		if l.Cue == cue {
			return true
		}
	}
	return false
}

// TestRegroundExtractionRecordsVersion proves extraction records the finding's
// current evidence_version on the lesson evidence, and that a repeat extraction
// of a still-confirmed finding whose evidence moved refreshes it to the new
// version (the re-validate half of re-grounding).
func TestRegroundExtractionRecordsVersion(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	taskID, findingID, _ := groundedTask(t, d, "ver")
	if got := groundedVersionOf(t, d, findingID); got != 0 {
		t.Fatalf("grounded version after first extract = %d, want 0", got)
	}
	// Evidence moves on the still-confirmed finding.
	if _, err := d.Exec(`UPDATE findings SET evidence_version=3 WHERE id=$1`, findingID); err != nil {
		t.Fatalf("bump evidence_version: %v", err)
	}
	if _, err := d.ExtractLessonsForTask(t.Context(), taskID); err != nil {
		t.Fatalf("re-extract: %v", err)
	}
	if got := groundedVersionOf(t, d, findingID); got != 3 {
		t.Fatalf("grounded version after re-extract = %d, want 3 (re-validate)", got)
	}
}

// TestTaskLessonsFreshnessFilter proves the selection filter: a lesson whose
// finding evidence is current is injected (positive twin), a lesson whose
// finding evidence_version has moved past the grounded version is held out, and
// re-extraction re-grounds it so it is injected again.
func TestTaskLessonsFreshnessFilter(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	taskID, findingID, cue := groundedTask(t, d, "fresh")

	// Twin (fresh): grounded==current, so the lesson is selected.
	if !taskSeesLesson(t, d, taskID, cue) {
		t.Fatalf("fresh lesson %q was not selected", cue)
	}
	// Drift: bump the finding's evidence_version without re-extracting.
	if _, err := d.Exec(`UPDATE findings SET evidence_version=5 WHERE id=$1`, findingID); err != nil {
		t.Fatalf("bump evidence_version: %v", err)
	}
	if taskSeesLesson(t, d, taskID, cue) {
		t.Fatalf("drifted lesson %q was still selected; the freshness filter did not hold it out", cue)
	}
	// Re-ground: re-extract refreshes the grounded version to current.
	if _, err := d.ExtractLessonsForTask(t.Context(), taskID); err != nil {
		t.Fatalf("re-extract: %v", err)
	}
	if !taskSeesLesson(t, d, taskID, cue) {
		t.Fatalf("re-grounded lesson %q was not selected again", cue)
	}
}

// TestRegroundStaleLessonsRegroundsDrifted proves a lesson whose only live
// evidence is a drifted finding row (the finding still exists, its
// evidence_version merely moved) is RE-GROUNDED in place — the grounded version
// is advanced to the finding's current version, the evidence row stays live, and
// the lesson is NOT retired. The finding still supports the lesson, so retiring
// it (the earlier behavior) was silent data loss: a traffic-evidence edit bumps
// the version without triggering extraction, so nothing would re-add the row.
// The suite drains any pre-existing drift first, so the count this call returns
// is exactly the one row created here.
func TestRegroundStaleLessonsRegroundsDrifted(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	if _, _, _, err := d.RegroundStaleLessons(t.Context()); err != nil {
		t.Fatalf("drain: %v", err)
	}
	_, findingID, cue := groundedTask(t, d, "drift")
	if _, err := d.Exec(`UPDATE findings SET evidence_version=2 WHERE id=$1`, findingID); err != nil {
		t.Fatalf("bump evidence_version: %v", err)
	}

	regrounded, withdrawn, retired, err := d.RegroundStaleLessons(t.Context())
	if err != nil {
		t.Fatalf("RegroundStaleLessons: %v", err)
	}
	if regrounded != 1 {
		t.Fatalf("regrounded = %d, want 1", regrounded)
	}
	if withdrawn != 0 {
		t.Fatalf("withdrawn = %d, want 0 (a present finding's evidence must not be withdrawn)", withdrawn)
	}
	if retired != 0 {
		t.Fatalf("retired = %d, want 0 (a still-supported lesson must not be retired)", retired)
	}
	if s := lessonStatus(t, d, cue); s == "retired" {
		t.Fatalf("lesson status = %q, want still live", s)
	}
	if got := groundedVersionOf(t, d, findingID); got != 2 {
		t.Fatalf("grounded version after reground = %d, want 2 (advanced to current)", got)
	}
	var live int
	if err := d.QueryRow(`SELECT COUNT(*) FROM rsi_lesson_evidence
		WHERE source_kind='finding' AND source_id=$1 AND withdrawn_at IS NULL`, findingID).Scan(&live); err != nil {
		t.Fatalf("count live evidence: %v", err)
	}
	if live != 1 {
		t.Fatalf("live finding evidence after reground = %d, want 1 (kept, re-grounded)", live)
	}
}

// TestRegroundStaleLessonsLeavesFresh is the positive twin: a lesson whose
// finding evidence is still current is untouched — nothing withdrawn, nothing
// retired, the lesson stays live.
func TestRegroundStaleLessonsLeavesFresh(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	if _, _, _, err := d.RegroundStaleLessons(t.Context()); err != nil {
		t.Fatalf("drain: %v", err)
	}
	_, findingID, cue := groundedTask(t, d, "keep")

	regrounded, withdrawn, retired, err := d.RegroundStaleLessons(t.Context())
	if err != nil {
		t.Fatalf("RegroundStaleLessons: %v", err)
	}
	if regrounded != 0 {
		t.Fatalf("regrounded = %d, want 0 (fresh evidence must not move)", regrounded)
	}
	if withdrawn != 0 {
		t.Fatalf("withdrawn = %d, want 0 (fresh evidence must not move)", withdrawn)
	}
	if retired != 0 {
		t.Fatalf("retired = %d, want 0", retired)
	}
	if s := lessonStatus(t, d, cue); s == "retired" {
		t.Fatalf("fresh lesson was retired; want still live")
	}
	if got := groundedVersionOf(t, d, findingID); got != 0 {
		t.Fatalf("fresh evidence grounded version = %d, want 0 (untouched)", got)
	}
}

// TestRegroundStaleLessonsRetiresOrphaned proves a lesson whose finding row no
// longer exists is re-grounded away: the orphaned evidence is withdrawn and the
// lesson retired.
func TestRegroundStaleLessonsRetiresOrphaned(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	if _, _, _, err := d.RegroundStaleLessons(t.Context()); err != nil {
		t.Fatalf("drain: %v", err)
	}
	_, findingID, cue := groundedTask(t, d, "orphan")
	// Delete the finding, orphaning the lesson's evidence row.
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, findingID); err != nil {
		t.Fatalf("delete finding: %v", err)
	}

	regrounded, withdrawn, retired, err := d.RegroundStaleLessons(t.Context())
	if err != nil {
		t.Fatalf("RegroundStaleLessons: %v", err)
	}
	if regrounded != 0 {
		t.Fatalf("regrounded = %d, want 0 (a gone finding cannot be re-grounded)", regrounded)
	}
	if withdrawn != 1 {
		t.Fatalf("withdrawn = %d, want 1", withdrawn)
	}
	if retired != 1 {
		t.Fatalf("retired = %d, want 1", retired)
	}
	if s := lessonStatus(t, d, cue); s != "retired" {
		t.Fatalf("orphaned lesson status = %q, want retired", s)
	}
}

// TestRegroundStaleLessonsSerializesOnEvidenceLock proves the re-grounding pass
// takes the shared finding-evidence advisory lock (the fix for the regrounder vs
// extraction lock-order deadlock). Extraction holds findingEvidenceLockKey for
// its whole transaction via WithEvidenceTx and locks lesson rows before evidence
// rows; the regrounder locks evidence rows before lesson rows. If the regrounder
// did not take the lock, the two could interleave and deadlock (40P01). Here a
// separate transaction holds the lock: the regrounder must block until it is
// released, then complete. The positive twin — the regrounder completing with no
// lock held — is exercised by every other test in this file.
func TestRegroundStaleLessonsSerializesOnEvidenceLock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	// A second connection holds findingEvidenceLockKey for the length of its tx.
	holder, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { holder.Close() })
	htx, err := holder.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatalf("begin holder tx: %v", err)
	}
	if _, err := htx.ExecContext(t.Context(), `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		t.Fatalf("holder acquire lock: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, _, _, e := d.RegroundStaleLessons(t.Context())
		done <- e
	}()

	// Blocked: with the lock held, the regrounder must not complete. It is a
	// sub-second operation otherwise, so still running after 1.5s means it is
	// waiting on the advisory lock.
	select {
	case e := <-done:
		htx.Rollback()
		t.Fatalf("regrounder completed while the evidence lock was held (err=%v); it did not take the lock", e)
	case <-time.After(1500 * time.Millisecond):
	}

	// Release the lock; the regrounder must now acquire it and finish.
	if err := htx.Rollback(); err != nil {
		t.Fatalf("release holder lock: %v", err)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatalf("regrounder after lock release: %v", e)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("regrounder did not complete after the evidence lock was released")
	}
}

// TestRSIGroundingSnapshotDeltas builds a known mix — one fresh, one drifted,
// one orphaned finding-grounded lesson, plus one retest-only lesson — and
// asserts the EXACT change each grounding count reports. Deltas keep it exact on
// a shared DB.
func TestRSIGroundingSnapshotDeltas(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })
	stamp := time.Now().UnixNano()

	before, err := d.RSIGroundingSnapshot(t.Context())
	if err != nil {
		t.Fatalf("snapshot before: %v", err)
	}

	// Fresh: grounded == current.
	groundedTask(t, d, "snap-fresh")

	// Drifted: bump after grounding.
	_, driftFinding, _ := groundedTask(t, d, "snap-drift")
	if _, err := d.Exec(`UPDATE findings SET evidence_version=7 WHERE id=$1`, driftFinding); err != nil {
		t.Fatalf("bump drift: %v", err)
	}

	// Orphaned: delete the finding after grounding.
	_, orphanFinding, _ := groundedTask(t, d, "snap-orphan")
	if _, err := d.Exec(`DELETE FROM findings WHERE id=$1`, orphanFinding); err != nil {
		t.Fatalf("delete orphan finding: %v", err)
	}

	// Retest-only lesson: live non-finding evidence, always fresh, never counted
	// as finding evidence or as stale-grounded.
	var retestLesson int64
	retestCue := fmt.Sprintf("snap-retest-%d", stamp)
	if err := d.QueryRow(`INSERT INTO rsi_lessons(dedupe_key,kind,cue,action)
		VALUES ($1,'positive',$2,'act') RETURNING id`,
		retestCue, retestCue).Scan(&retestLesson); err != nil {
		t.Fatalf("insert retest lesson: %v", err)
	}
	t.Cleanup(func() { cleanupExec(t, d, `DELETE FROM rsi_lessons WHERE id=$1`, retestLesson) })
	if _, err := d.Exec(`INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail)
		VALUES ($1,'retest',424242,'v')`, retestLesson); err != nil {
		t.Fatalf("insert retest evidence: %v", err)
	}

	after, err := d.RSIGroundingSnapshot(t.Context())
	if err != nil {
		t.Fatalf("snapshot after: %v", err)
	}

	if got := after.LiveFindingEvidence - before.LiveFindingEvidence; got != 3 {
		t.Fatalf("live_finding_evidence delta = %d, want 3", got)
	}
	if got := after.Fresh - before.Fresh; got != 1 {
		t.Fatalf("fresh delta = %d, want 1", got)
	}
	if got := after.Drifted - before.Drifted; got != 1 {
		t.Fatalf("drifted delta = %d, want 1", got)
	}
	if got := after.Orphaned - before.Orphaned; got != 1 {
		t.Fatalf("orphaned delta = %d, want 1", got)
	}
	// Drifted lesson + orphaned lesson have no fresh live evidence; fresh lesson
	// and retest-only lesson do, so only two are stale-grounded.
	if got := after.StaleGroundedLessons - before.StaleGroundedLessons; got != 2 {
		t.Fatalf("stale_grounded_lessons delta = %d, want 2", got)
	}
}
