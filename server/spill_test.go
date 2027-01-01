package server

import (
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// Deleting a conversation removes the spill directory of its chat session only: the
// spills of another conversation and the session's run directory stay.
func TestRemoveConversationSpill(t *testing.T) {
	t.Parallel()
	dataDir := t.TempDir()
	s := &Server{m: &Manager{dir: dataDir}}
	spill := agent.SessionSpillDir(dataDir, s.convBusyKey(5))
	if spill != filepath.Join(dataDir, "spill", "sessions", "conv-5") {
		t.Fatalf("session spill directory = %s", spill)
	}
	kept := []string{
		filepath.Join("spill", "sessions", "conv-50", "output-1-2.txt"),
		filepath.Join("spill", "tasks", "5", "output-1-3.txt"),
		filepath.Join("sessions", "conv-5", "notes.txt"),
	}
	for _, path := range append([]string{filepath.Join("spill", "sessions", "conv-5", "output-1-1.txt")}, kept...) {
		createDeleteFixture(t, dataDir, path, false)
	}
	s.removeConversationSpill(5, "")
	assertPathMissing(t, spill)
	for _, path := range kept {
		assertPathExists(t, filepath.Join(dataDir, path))
	}
	// A conversation with an immutable session key removes only that key's spill dir.
	customKey := "conv-0123456789abcdef0123456789abcdef"
	customSpill := agent.SessionSpillDir(dataDir, customKey)
	createDeleteFixture(t, dataDir, filepath.Join("spill", "sessions", customKey, "output-2-1.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("spill", "sessions", "conv-5", "output-legacy.txt"), false)
	createDeleteFixture(t, dataDir, filepath.Join("sessions", customKey, "notes.txt"), false)
	s.removeConversationSpill(5, customKey)
	assertPathMissing(t, customSpill)
	assertPathExists(t, filepath.Join(dataDir, "spill", "sessions", "conv-5", "output-legacy.txt"))
	assertPathExists(t, filepath.Join(dataDir, "sessions", customKey, "notes.txt"))
	// Invalid keys must be ignored without touching sibling spill directories.
	s.removeConversationSpill(5, "../tasks/5")
	assertPathExists(t, filepath.Join(dataDir, "spill", "tasks", "5", "output-1-3.txt"))
	// A conversation that never spilled has nothing to remove.
	s.removeConversationSpill(6, "")
}
