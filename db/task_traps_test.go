package db

import "testing"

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
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, task.ID) })

	if pending, err := d.TaskTrapPending(task.ID); err != nil {
		t.Fatalf("TaskTrapPending (none yet): %v", err)
	} else if pending {
		t.Fatalf("TaskTrapPending = true before any trap was recorded")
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

	// Clearing one trap must not clear TaskTrapPending while the other is still
	// pending.
	cleared, err := d.ClearTaskTrap(task.ID, id1, "operator-alice")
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

	// Clearing an already-cleared trap is a no-op, not an error.
	clearedAgain, err := d.ClearTaskTrap(task.ID, id1, "operator-bob")
	if err != nil {
		t.Fatalf("ClearTaskTrap id1 (repeat): %v", err)
	}
	if clearedAgain {
		t.Fatalf("ClearTaskTrap id1 (repeat) reported cleared=true")
	}

	if _, err := d.ClearTaskTrap(task.ID, id2, "operator-alice"); err != nil {
		t.Fatalf("ClearTaskTrap id2: %v", err)
	}
	if pending, err := d.TaskTrapPending(task.ID); err != nil {
		t.Fatalf("TaskTrapPending (both cleared): %v", err)
	} else if pending {
		t.Fatalf("TaskTrapPending = true after both traps were cleared")
	}
}
