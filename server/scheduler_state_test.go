package server

import (
	"context"
	"testing"
)

// Audit M6: the scheduler's persisted state (watermarks + fired sets) had no
// direct tests — a corrupted value or a lost re-seed guard would silently
// re-fire triggers. These cover: first-run seeding, the survive-re-init guard,
// cross-"restart" dedupe, and corrupt-JSON degradation. Rows live in the
// shared test database, so every key this test touches is deleted on cleanup.
func TestSchedulerStatePersistenceAndReseed(t *testing.T) {
	skipWithoutDSN(t)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	ctx := context.Background()
	keys := []string{schedKeyLastFinding, schedKeyFiredGoals, schedKeyFiredTimeouts, schedKeyLastToolCall, schedKeyLastTaskCreate}
	cleanKeys := func() {
		t.Helper()
		if _, err := m.pg.ExecContext(ctx, `DELETE FROM scheduler_state WHERE key = ANY($1)`, keys); err != nil {
			t.Fatal(err)
		}
	}
	cleanKeys() // own the keys even if an earlier run left residue
	t.Cleanup(cleanKeys)

	sc := &Scheduler{pg: m.pg}

	// 1. First run seeds every watermark/fired-set (never left empty).
	sc.init()
	for _, k := range keys {
		if sc.mustState(k) == "" {
			t.Fatalf("init left %s empty", k)
		}
	}

	// 2. A watermark already on disk survives re-init (no re-seed stampede).
	if err := m.pg.SetSchedState(schedKeyLastFinding, "42"); err != nil {
		t.Fatal(err)
	}
	reborn := &Scheduler{pg: m.pg}
	reborn.init()
	if got := reborn.mustState(schedKeyLastFinding); got != "42" {
		t.Fatalf("re-init overwrote the watermark: %q, want 42", got)
	}

	// 3. Fired sets round-trip and dedupe across a restart (new Scheduler, same DB).
	reborn.saveFiredSet(schedKeyFiredGoals, map[int64]bool{7: true})
	afterRestart := &Scheduler{pg: m.pg}
	set := afterRestart.firedSet(schedKeyFiredGoals)
	if len(set) != 1 || !set[7] {
		t.Fatalf("fired set did not survive the restart: %#v", set)
	}
	afterRestart.saveFiredSet(schedKeyFiredGoals, map[int64]bool{7: true, 9: true})
	final := &Scheduler{pg: m.pg}
	set = final.firedSet(schedKeyFiredGoals)
	if len(set) != 2 || !set[7] || !set[9] {
		t.Fatalf("updated fired set lost members: %#v", set)
	}

	// 4. Corrupt JSON degrades to the empty set — triggers may re-fire once,
	// but nothing panics and the next save heals the value.
	if err := m.pg.SetSchedState(schedKeyFiredTimeouts, "not json"); err != nil {
		t.Fatal(err)
	}
	if healed := final.firedSet(schedKeyFiredTimeouts); len(healed) != 0 {
		t.Fatalf("corrupt fired set should read as empty, got %#v", healed)
	}
	final.saveFiredSet(schedKeyFiredTimeouts, map[int64]bool{3: true})
	if healed := final.firedSet(schedKeyFiredTimeouts); len(healed) != 1 || !healed[3] {
		t.Fatalf("save over corrupt value did not heal it: %#v", healed)
	}
}
