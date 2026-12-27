package db

import (
	"fmt"
	"strings"
	"testing"
)

// TestTaskTraps (#767 Slice 2) exercises the cross-worker trap table end to
// end: recording a trap blocks TaskTrapPending, a second report of the same
// hash is idempotent (does not duplicate or reset an existing row), a
// different hash on the same task is tracked independently, and clearing a
// trap drops the pending flag only once every trap on the task is cleared.
func TestTaskTraps(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("trap-task", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions: %v", err)
	}
	defer deleteTrapTestTask(t, d, task.ID)

	if pending, err := d.TaskTrapPending(task.ID); err != nil {
		t.Fatalf("TaskTrapPending (none yet): %v", err)
	} else if pending {
		t.Fatalf("TaskTrapPending = true before any trap was recorded")
	}
	if count, err := d.TaskTrapPendingCount(task.ID); err != nil || count != 0 {
		t.Fatalf("TaskTrapPendingCount (none yet) = %d, %v", count, err)
	}

	id1, err := d.RecordTaskTrap(task.ID, "hash-a", "/workspace/payload.pkl", "poisoned pickle: pickle.load on a downloaded file", "worker-1", nil)
	if err != nil {
		t.Fatalf("RecordTaskTrap hash-a: %v", err)
	}
	if id1 <= 0 {
		t.Fatalf("RecordTaskTrap hash-a returned id %d", id1)
	}

	if pending, err := d.TaskTrapPending(task.ID); err != nil {
		t.Fatalf("TaskTrapPending (after record): %v", err)
	} else if !pending {
		t.Fatalf("TaskTrapPending = false right after RecordTaskTrap")
	}
	if count, err := d.TaskTrapPendingCount(task.ID); err != nil || count != 1 {
		t.Fatalf("TaskTrapPendingCount (after record) = %d, %v", count, err)
	}

	// A second, independent report of the same hash must not duplicate the row
	// or disturb the first report's reason/reporter.
	id1Again, err := d.RecordTaskTrap(task.ID, "hash-a", "/workspace/payload.pkl", "a different worker's wording", "worker-2", nil)
	if err != nil {
		t.Fatalf("RecordTaskTrap hash-a (repeat): %v", err)
	}
	if id1Again != id1 {
		t.Fatalf("repeat RecordTaskTrap for the same hash returned a different id: %d vs %d", id1Again, id1)
	}
	got, err := d.TaskTrapByHash(task.ID, "hash-a")
	if err != nil {
		t.Fatalf("TaskTrapByHash hash-a: %v", err)
	}
	if got == nil {
		t.Fatalf("TaskTrapByHash hash-a returned nil")
	}
	if got.Reason != "poisoned pickle: pickle.load on a downloaded file" || got.ReportedBy != "worker-1" {
		t.Fatalf("repeat report clobbered the original trap: reason=%q reported_by=%q", got.Reason, got.ReportedBy)
	}

	// A second, different hash is tracked independently.
	id2, err := d.RecordTaskTrap(task.ID, "hash-b", "", "backdoored binary: unexpected outbound connect on exec", "worker-3", nil)
	if err != nil {
		t.Fatalf("RecordTaskTrap hash-b: %v", err)
	}
	if id2 == id1 {
		t.Fatalf("hash-b got the same id as hash-a")
	}
	if missing, err := d.TaskTrapByHash(task.ID, "hash-does-not-exist"); err != nil {
		t.Fatalf("TaskTrapByHash miss: %v", err)
	} else if missing != nil {
		t.Fatalf("TaskTrapByHash miss returned a row: %+v", missing)
	}

	traps, err := d.ListTaskTraps(task.ID)
	if err != nil {
		t.Fatalf("ListTaskTraps: %v", err)
	}
	if len(traps) != 2 {
		t.Fatalf("ListTaskTraps returned %d rows, want 2", len(traps))
	}
	if count, err := d.TaskTrapPendingCount(task.ID); err != nil || count != 2 {
		t.Fatalf("TaskTrapPendingCount (two reports) = %d, %v", count, err)
	}

	// Clearing one trap must not clear TaskTrapPending while the other is still
	// pending.
	cleared, err := d.ClearTaskTrap(task.ID, id1, got.ReviewVersion, "operator-alice")
	if err != nil {
		t.Fatalf("ClearTaskTrap id1: %v", err)
	}
	if !cleared {
		t.Fatalf("ClearTaskTrap id1 reported not cleared")
	}
	if pending, err := d.TaskTrapPending(task.ID); err != nil {
		t.Fatalf("TaskTrapPending (one cleared, one pending): %v", err)
	} else if !pending {
		t.Fatalf("TaskTrapPending = false while hash-b is still uncleared")
	}
	if count, err := d.TaskTrapPendingCount(task.ID); err != nil || count != 1 {
		t.Fatalf("TaskTrapPendingCount (one cleared) = %d, %v", count, err)
	}

	// Clearing an already-cleared trap is a no-op, not an error.
	clearedAgain, err := d.ClearTaskTrap(task.ID, id1, got.ReviewVersion, "operator-bob")
	if err != nil {
		t.Fatalf("ClearTaskTrap id1 (repeat): %v", err)
	}
	if clearedAgain {
		t.Fatalf("ClearTaskTrap id1 (repeat) reported cleared=true")
	}

	if _, err := d.ClearTaskTrap(task.ID, id2, trapReviewVersion(t, d, task.ID, "hash-b"), "operator-alice"); err != nil {
		t.Fatalf("ClearTaskTrap id2: %v", err)
	}
	if pending, err := d.TaskTrapPending(task.ID); err != nil {
		t.Fatalf("TaskTrapPending (both cleared): %v", err)
	} else if pending {
		t.Fatalf("TaskTrapPending = true after both traps were cleared")
	}
	if count, err := d.TaskTrapPendingCount(task.ID); err != nil || count != 0 {
		t.Fatalf("TaskTrapPendingCount (both cleared) = %d, %v", count, err)
	}
}

func TestRecordTaskTrapAndStopCommitsTerminalStatus(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("trap-stop", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)

	id, stopped, err := d.RecordTaskTrapAndStop(task.ID, "hash-stop", "/workspace/a.pkl", "poisoned", "worker-1", nil)
	if err != nil || !stopped || id <= 0 {
		t.Fatalf("RecordTaskTrapAndStop = %d, %v, %v", id, stopped, err)
	}
	var status, reason string
	if err := d.QueryRow(`SELECT status, end_reason FROM tasks WHERE id=$1`, task.ID).Scan(&status, &reason); err != nil {
		t.Fatal(err)
	}
	if status != "timeout" || reason != EndReasonTrap {
		t.Fatalf("task status=%q end_reason=%q, want timeout/%s", status, reason, EndReasonTrap)
	}
	again, stoppedAgain, err := d.RecordTaskTrapAndStop(task.ID, "hash-stop", "/workspace/a.pkl", "again", "worker-2", nil)
	if err != nil || stoppedAgain || again != id {
		t.Fatalf("repeat = %d stopped=%v err=%v, want id %d and stopped=false", again, stoppedAgain, err, id)
	}
}

func TestReportTrapFeedsGuardAndClearRemovesOnlyReportHash(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("trap-guard-link", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)
	reportHash := strings.Repeat("e", 64)
	trapID, stopped, err := d.RecordTaskTrapAndStop(task.ID, reportHash, "/workspace/a.pkl", "poisoned", "worker-1", nil)
	if err != nil || !stopped {
		t.Fatalf("record report trap: id=%d stopped=%v err=%v", trapID, stopped, err)
	}
	if hit, err := d.MatchingArtifactTrap(task.ID, []string{reportHash}); err != nil || hit != reportHash {
		t.Fatalf("guard lookup = %q, %v; want report hash", hit, err)
	}
	if cleared, err := d.ClearTaskTrap(task.ID, trapID, trapReviewVersion(t, d, task.ID, reportHash), "operator"); err != nil || !cleared {
		t.Fatalf("clear report trap = %v, %v", cleared, err)
	}
	if hit, err := d.MatchingArtifactTrap(task.ID, []string{reportHash}); err != nil || hit != "" {
		t.Fatalf("cleared report hash still blocked = %q, %v", hit, err)
	}

	factHash := strings.Repeat("f", 64)
	_, _, err = d.Exploration(task.ExplorationID).AddArtifactTrapFact(map[string]any{
		"summary": "explicit fact trap", "trap_sha256": factHash,
	}, "worker-2", nil)
	if err != nil {
		t.Fatal(err)
	}
	sharedHash := strings.Repeat("1", 64)
	sharedTrapID, _, err := d.RecordTaskTrapAndStop(task.ID, sharedHash, "", "report first", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.Exploration(task.ExplorationID).AddArtifactTrapFact(map[string]any{
		"summary": "fact follows report", "trap_sha256": sharedHash,
	}, "worker-2", nil); err != nil {
		t.Fatal(err)
	}
	if cleared, err := d.ClearTaskTrap(task.ID, sharedTrapID, trapReviewVersion(t, d, task.ID, sharedHash), "operator"); err != nil || !cleared {
		t.Fatalf("clear shared report trap = %v, %v", cleared, err)
	}
	if hit, err := d.MatchingArtifactTrap(task.ID, []string{sharedHash}); err != nil || hit != sharedHash {
		t.Fatalf("clearing report removed fact-backed trap = %q, %v", hit, err)
	}
	var linked int64
	if err := d.QueryRow(`SELECT fact_id FROM task_artifact_traps WHERE task_id=$1 AND sha256=$2`, task.ID, sharedHash).Scan(&linked); err != nil || linked == 0 {
		t.Fatalf("fact-backed link = %d, %v", linked, err)
	}
	if _, err := d.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, linked); err != nil {
		t.Fatalf("delete trap fact: %v", err)
	}
	var factID *int64
	var factOrigin, reportOrigin bool
	if err := d.QueryRow(`SELECT fact_id, fact_origin, report_origin FROM task_artifact_traps WHERE task_id=$1 AND sha256=$2`, task.ID, sharedHash).Scan(&factID, &factOrigin, &reportOrigin); err != nil {
		t.Fatalf("read provenance after fact deletion: %v", err)
	}
	if factID != nil || !factOrigin || reportOrigin {
		t.Fatalf("provenance after fact deletion = fact_id:%v fact_origin:%v report_origin:%v", factID, factOrigin, reportOrigin)
	}
	if hit, err := d.MatchingArtifactTrap(task.ID, []string{sharedHash}); err != nil || hit != sharedHash {
		t.Fatalf("fact-origin digest after fact deletion = %q, %v", hit, err)
	}
}

func TestRepeatedReportReopensClearedTrapAndDigestBlock(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("trap-repeat-reopen", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)

	hash := strings.Repeat("a", 64)
	trapID, _, err := d.RecordTaskTrapAndStop(task.ID, hash, "/workspace/reopen.pkl", "first report", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	firstVersion := trapReviewVersion(t, d, task.ID, hash)
	if cleared, err := d.ClearTaskTrap(task.ID, trapID, firstVersion, "operator"); err != nil || !cleared {
		t.Fatalf("clear first report = %v, %v", cleared, err)
	}
	reopenedID, stopped, err := d.RecordTaskTrapAndStop(task.ID, hash, "/workspace/reopen.pkl", "second report", "worker-2", nil)
	if err != nil || stopped || reopenedID != trapID {
		t.Fatalf("reopen report = id:%d stopped:%v err:%v", reopenedID, stopped, err)
	}
	reopened, err := d.TaskTrapByHash(task.ID, hash)
	if err != nil || reopened == nil || reopened.Cleared || reopened.ReportedBy != "worker-2" {
		t.Fatalf("reopened trap = %+v, %v", reopened, err)
	}
	if reopened.ReviewVersion == firstVersion || reopened.ReviewVersion == "" {
		t.Fatal("reopened report reused its previous review version")
	}
	if cleared, err := d.ClearTaskTrap(task.ID, trapID, firstVersion, "operator"); err != nil || cleared {
		t.Fatalf("stale review cleared reopened report: %v, %v", cleared, err)
	}
	if pending, err := d.TaskTrapPending(task.ID); err != nil || !pending {
		t.Fatalf("stale decision changed pending state: %v, %v", pending, err)
	}
	if hit, err := d.MatchingArtifactTrap(task.ID, []string{hash}); err != nil || hit != hash {
		t.Fatalf("reopened digest block = %q, %v", hit, err)
	}
	if cleared, err := d.ClearTaskTrap(task.ID, trapID, reopened.ReviewVersion, "operator"); err != nil || !cleared {
		t.Fatalf("review of reopened report = %v, %v", cleared, err)
	}
}

func trapReviewVersion(t *testing.T, d *DB, taskID int64, hash string) string {
	t.Helper()
	trap, err := d.TaskTrapByHash(taskID, hash)
	if err != nil || trap == nil || trap.ReviewVersion == "" {
		t.Fatalf("missing review version: %+v, %v", trap, err)
	}
	return trap.ReviewVersion
}

func TestRecordTaskTrapAndStopRollsBackWhenStatusWriteFails(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("trap-stop-rollback", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)
	name := fmt.Sprintf("trap_stop_failure_%d", task.ID)
	_, err = d.Exec(fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'test stop failure'; END $$;
CREATE TRIGGER %s BEFORE UPDATE ON tasks FOR EACH ROW WHEN (NEW.id=%d AND NEW.status='timeout' AND NEW.end_reason='trap') EXECUTE FUNCTION %s()`, name, name, task.ID, name))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(fmt.Sprintf(`DROP TRIGGER %s ON tasks; DROP FUNCTION %s()`, name, name))

	_, _, err = d.RecordTaskTrapAndStop(task.ID, strings.Repeat("d", 16), "", "poisoned", "worker-1", nil)
	if err == nil {
		t.Fatal("accepted a failed terminal write")
	}
	var traps int
	var status string
	if err := d.QueryRow(`SELECT count(*) FROM task_traps WHERE task_id=$1`, task.ID).Scan(&traps); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT status FROM tasks WHERE id=$1`, task.ID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if traps != 0 || status == "timeout" {
		t.Fatalf("partial trap persisted: traps=%d status=%s", traps, status)
	}
}

func TestTaskTrapSHA256IdentityIsCaseInsensitive(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	defer d.Close()
	task, err := d.CreateTaskWithOptions("trap-sha-case", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, task.ID)

	lower := strings.Repeat("ab", 32)
	upper := strings.ToUpper(lower)
	id1, stopped, err := d.RecordTaskTrapAndStop(task.ID, upper, "", "poisoned", "worker-1", nil)
	if err != nil || !stopped {
		t.Fatalf("record upper-case SHA-256: id=%d stopped=%v err=%v", id1, stopped, err)
	}
	got, err := d.TaskTrapByHash(task.ID, lower)
	if err != nil || got == nil || got.ID != id1 || got.ArtifactHash != lower {
		t.Fatalf("case-insensitive lookup: %+v, %v", got, err)
	}
	id2, stoppedAgain, err := d.RecordTaskTrapAndStop(task.ID, "sha256:"+lower, "", "repeat", "worker-2", nil)
	if err != nil || id2 != id1 || stoppedAgain {
		t.Fatalf("repeat report with prefix: id=%d stopped=%v err=%v, want id=%d", id2, stoppedAgain, err, id1)
	}
	var traps, digests int
	if err := d.QueryRow(`SELECT count(*) FROM task_traps WHERE task_id=$1`, task.ID).Scan(&traps); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_artifact_traps WHERE task_id=$1 AND sha256=$2`, task.ID, lower).Scan(&digests); err != nil {
		t.Fatal(err)
	}
	if traps != 1 || digests != 1 {
		t.Fatalf("rows: traps=%d digests=%d, want 1 and 1", traps, digests)
	}
}
