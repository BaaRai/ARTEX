package db

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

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
	b, err := d.CreateTask("trap-b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("hostile pickle"))
	h := hex.EncodeToString(sum[:])

	inserted, err := d.RecordArtifactTrap(a.ID, h, 0)
	if err != nil || !inserted {
		t.Fatalf("insert trap: inserted=%v err=%v", inserted, err)
	}
	again, err := d.RecordArtifactTrap(a.ID, h, 0)
	if err != nil || again {
		t.Fatalf("duplicate trap: inserted=%v err=%v", again, err)
	}
	hit, err := d.MatchingArtifactTrap(a.ID, []string{h})
	if err != nil || hit != h {
		t.Fatalf("task A matching = %q %v", hit, err)
	}
	other, err := d.MatchingArtifactTrap(b.ID, []string{h})
	if err != nil || other != "" {
		t.Fatalf("task B must not see A's trap: %q %v", other, err)
	}
	if _, err := NormalizeArtifactSHA256("not-a-hash"); err == nil {
		t.Fatal("short digest was accepted")
	}
}
