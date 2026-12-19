package db

import (
	"os"
	"path/filepath"
	"testing"
)

// spillPointerDetail is the notice tool.Capture appends to a bounded result.
func spillPointerDetail(path string) string {
	return "head of output\n\n... <persisted-output>[Output too large: full 999 bytes / 3 lines.Full output saved to  " + path + " </persisted-output>"
}

func TestActivityTraceSearchCoversSpilledOutput(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("spill search", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM activity WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	intentID, err := es.AddNode(KindIntent, map[string]any{"summary": "probe upload"}, 1, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}

	spillDir := t.TempDir()
	otherDir := t.TempDir()
	unrelatedDir := t.TempDir()
	spillPath := filepath.Join(spillDir, "output-1-1.txt")
	if err := os.WriteFile(spillPath, []byte("line one\nSPILLED-SECRET-MARKER\nline three\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	outsidePath := filepath.Join(otherDir, "secret.txt")
	if err := os.WriteFile(outsidePath, []byte("SPILLED-SECRET-MARKER outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The stored detail only has the head plus the pointer.
	if _, err := es.AppendActivity(Activity{
		NodeID: &intentID, Worker: "worker", Kind: "tool_result", Tool: "Bash",
		Summary: "Bash output", Detail: spillPointerDetail(spillPath),
	}); err != nil {
		t.Fatal(err)
	}
	// A pointer outside the trusted roots must never be followed.
	if _, err := es.AppendActivity(Activity{
		NodeID: &intentID, Worker: "worker", Kind: "tool_result", Tool: "Bash",
		Summary: "Bash output", Detail: spillPointerDetail(outsidePath),
	}); err != nil {
		t.Fatal(err)
	}

	q := "SPILLED-SECRET-MARKER"
	if hits, err := es.ActivityTraceSearch(&intentID, q, 10); err != nil || len(hits) != 0 {
		t.Fatalf("without spill roots the head-only detail must not match: hits=%d err=%v", len(hits), err)
	}
	hits, err := es.ActivityTraceSearch(&intentID, q, 10, spillDir)
	if err != nil || len(hits) != 1 {
		t.Fatalf("spilled output must be searched inside its root: hits=%d err=%v", len(hits), err)
	}
	if hits, err := es.ActivityTraceSearch(&intentID, q, 10, unrelatedDir); err != nil || len(hits) != 0 {
		t.Fatalf("a pointer outside the roots must not be followed: hits=%d err=%v", len(hits), err)
	}
	// The inherited-source path uses the terminal-intent search.
	if hits, err := es.ActivityTraceSearchTerminalIntents(q, 10, spillDir); err != nil || len(hits) != 1 {
		t.Fatalf("terminal-intent search must cover spilled output: hits=%d err=%v", len(hits), err)
	}
}

func TestSpillRootFor(t *testing.T) {
	root := filepath.Join(t.TempDir(), "spill")
	if spillRootFor(filepath.Join(root, "output-1.txt"), []string{root}) != root {
		t.Fatal("a file inside the root must resolve to it")
	}
	if spillRootFor(filepath.Join(root, "..", "output-1.txt"), []string{root}) != "" {
		t.Fatal("a traversal outside the root must not be allowed")
	}
	if spillRootFor("relative/output.txt", []string{root}) != "" {
		t.Fatal("a relative pointer must not be allowed")
	}
	if spillRootFor(filepath.Join(root, "output-1.txt"), nil) != "" {
		t.Fatal("no roots must allow nothing")
	}
}

// The containment check must apply to the file actually opened: a symlink
// written inside a trusted run directory may not make the search read, and
// report on, a file outside it.
func TestSpillFileContainsRefusesSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("LINKED-SECRET-MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "output-link.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	budget := int64(1 << 20)
	if spillFileContains(root, link, "linked-secret-marker", &budget) {
		t.Fatal("the search followed a symlink out of its root")
	}
	inside := filepath.Join(root, "output.txt")
	if err := os.WriteFile(inside, []byte("INSIDE-MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !spillFileContains(root, inside, "inside-marker", &budget) {
		t.Fatal("a regular file inside the root must be read")
	}
}
