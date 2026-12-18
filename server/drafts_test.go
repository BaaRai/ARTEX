package server

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestCleanupStaleDrafts(t *testing.T) {
	dataDir := t.TempDir()
	now := time.Now()
	old := now.Add(-draftRetention - time.Hour)
	fresh := now.Add(-time.Hour)

	stale := filepath.Join(dataDir, "drafts", "stale", "uploads", "payload.txt")
	freshDraft := filepath.Join(dataDir, "drafts", "fresh", "uploads", "payload.txt")
	for _, path := range []string{stale, freshDraft} {
		createDeleteFixture(t, dataDir, mustRel(t, dataDir, path), false)
	}
	if err := os.Chtimes(filepath.Join(dataDir, "drafts", "stale"), old, old); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(filepath.Join(dataDir, "drafts", "fresh"), fresh, fresh); err != nil {
		t.Fatal(err)
	}
	// A symlink in the drafts root is not followed or removed.
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dataDir, "drafts", "link")); err != nil {
		t.Fatal(err)
	}
	if err := cleanupStaleDrafts(dataDir, now); err != nil {
		t.Fatal(err)
	}
	assertPathMissing(t, filepath.Join(dataDir, "drafts", "stale"))
	assertPathExists(t, filepath.Join(dataDir, "drafts", "fresh", "uploads", "payload.txt"))
	assertPathExists(t, filepath.Join(outside, "keep.txt"))
	if _, err := os.Lstat(filepath.Join(dataDir, "drafts", "link")); err != nil {
		t.Fatalf("symlink draft entry removed: %v", err)
	}
	// Missing drafts directory is a no-op.
	if err := cleanupStaleDrafts(t.TempDir(), now); err != nil {
		t.Fatal(err)
	}
}

func mustRel(t *testing.T, root, path string) string {
	t.Helper()
	rel, err := filepath.Rel(root, path)
	if err != nil {
		t.Fatal(err)
	}
	return rel
}
