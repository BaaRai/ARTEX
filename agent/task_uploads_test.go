package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyTaskUploadsToIntent(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "tasks", "4", "main", "uploads")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyTaskUploadsToIntent(dir, 4, 9); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "tasks", "4", "i9", "uploads", "note.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("copied %q", got)
	}
}
