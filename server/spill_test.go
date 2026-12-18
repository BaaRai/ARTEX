package server

import (
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// Deleting a conversation removes its chat session spill, workspace/uploads,
// transcript, noa archive, shared browser profile and retest artifacts, while
// leaving other conversations and tasks alone.
func TestRemoveConversationSpill(t *testing.T) {
	dataDir := t.TempDir()
	s := &Server{m: &Manager{dir: dataDir}}
	spill := agent.SessionSpillDir(dataDir, s.convBusyKey(5))
	if spill != filepath.Join(dataDir, "spill", "sessions", "conv-5") {
		t.Fatalf("session spill directory = %s", spill)
	}
	removed := []string{
		filepath.Join("spill", "sessions", "conv-5", "output-1-1.txt"),
		filepath.Join("sessions", "conv-5", "uploads", "report.txt"),
		filepath.Join("transcripts", "conv-5.jsonl"),
		filepath.Join("transcripts", "conv-5", "subagents", "agent-1.jsonl"),
		filepath.Join("noa", "chat-conv-5", "archive.json"),
		filepath.Join("browser-profiles", "session-conv-5", "Cookies"),
		filepath.Join("tasks", "retest-5", "probe.txt"),
		filepath.Join("spill", "tasks", "retest-5", "output-1-1.txt"),
		filepath.Join("egress-audit", "retest-5", "egress.jsonl"),
		filepath.Join("egress-audit", "_capture-ca", "retest-5", "ca.pem"),
	}
	kept := []string{
		filepath.Join("spill", "sessions", "conv-50", "output-1-2.txt"),
		filepath.Join("spill", "tasks", "5", "output-1-3.txt"),
		filepath.Join("sessions", "conv-50", "notes.txt"),
		filepath.Join("transcripts", "conv-50.jsonl"),
		filepath.Join("noa", "chat-conv-50", "archive.json"),
		filepath.Join("browser-profiles", "session-conv-50", "Cookies"),
		filepath.Join("tasks", "retest-50", "probe.txt"),
		filepath.Join("tasks", "5", "main", "notes.txt"),
		filepath.Join("egress-audit", "retest-50", "egress.jsonl"),
		filepath.Join("egress-audit", "5", "egress.jsonl"),
	}
	for _, path := range append(removed, kept...) {
		createDeleteFixture(t, dataDir, path, false)
	}
	s.removeConversationSpill(5)
	for _, path := range removed {
		assertPathMissing(t, filepath.Join(dataDir, path))
	}
	for _, path := range kept {
		assertPathExists(t, filepath.Join(dataDir, path))
	}
	// A conversation that never spilled has nothing to remove.
	s.removeConversationSpill(6)
}
