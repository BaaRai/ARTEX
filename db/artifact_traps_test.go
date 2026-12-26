package db

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func deleteTrapTestTask(t *testing.T, database *DB, taskID int64) {
	t.Helper()
	if err := database.DeleteTask(taskID); err != nil {
		t.Errorf("delete trap test task %d: %v", taskID, err)
	}
}

func TestArtifactTrapIsTaskScoped(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { d.Close() })

	a, err := d.CreateTask("trap-a", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, a.ID)
	b, err := d.CreateTask("trap-b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer deleteTrapTestTask(t, d, b.ID)
	sum := sha256.Sum256([]byte("hostile pickle"))
	h := hex.EncodeToString(sum[:])

	inserted, err := d.RecordArtifactTrap(a.ID, h, 0)
	if err != nil || !inserted {
		t.Fatalf("insert trap: inserted=%v err=%v", inserted, err)
	}
	inserted, err = d.RecordArtifactTrap(a.ID, h, 0)
	if err != nil || inserted {
		t.Fatalf("duplicate trap: inserted=%v err=%v", inserted, err)
	}
	persisted, err := d.GetTask(a.ID)
	if err != nil || persisted == nil || !persisted.Paused {
		t.Fatalf("initial trap did not durably pause task: task=%+v err=%v", persisted, err)
	}
	if err := d.SetPaused(a.ID, false); err != nil {
		t.Fatal(err)
	}
	inserted, err = d.RecordArtifactTrap(a.ID, h, 0)
	if err != nil || inserted {
		t.Fatalf("replayed trap: inserted=%v err=%v", inserted, err)
	}
	persisted, err = d.GetTask(a.ID)
	if err != nil || persisted == nil || persisted.Paused {
		t.Fatalf("trap replay overwrote operator resume: task=%+v err=%v", persisted, err)
	}
	hit, err := d.MatchingArtifactTrap(a.ID, []string{h})
	if err != nil || hit != h {
		t.Fatalf("task A matching = %q %v", hit, err)
	}
	fact, err := d.Exploration(a.ExplorationID).AddNode(KindFact, map[string]any{"summary": "task A"}, 1, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.RecordTaskTrapAndStop(b.ID, h, "", "foreign fact", "worker", &fact); err == nil {
		t.Fatal("task B accepted a report linked to task A's fact")
	}
	other, err := d.MatchingArtifactTrap(b.ID, []string{h})
	if err != nil || other != "" {
		t.Fatalf("task B must not see A's trap: %q %v", other, err)
	}
	if _, err := NormalizeArtifactSHA256("not-a-hash"); err == nil {
		t.Fatal("short digest was accepted")
	}
}
