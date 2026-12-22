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

func TestCopyTaskUploadsRejectsASymlinkedSourceDir(t *testing.T) {
	dir := t.TempDir()
	mainDir := filepath.Join(dir, "tasks", "4", "main")
	if err := os.MkdirAll(mainDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(mainDir, "uploads")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "tasks", "4", "i9"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyTaskUploadsToIntent(dir, 4, 9); err == nil {
		t.Fatal("expected a symlinked uploads directory to be rejected")
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", "4", "i9", "uploads", "secret.txt")); !os.IsNotExist(err) {
		t.Fatal("a file outside the task directory was copied")
	}
}

func TestCopyTaskUploadsRejectsASymlinkedDestination(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "tasks", "4", "main", "uploads")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	intent := filepath.Join(dir, "tasks", "4", "i9")
	if err := os.MkdirAll(intent, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(intent, "uploads")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if err := copyTaskUploadsToIntent(dir, 4, 9); err == nil {
		t.Fatal("expected a symlinked destination to be rejected")
	}
	if _, err := os.Stat(filepath.Join(outside, "note.txt")); !os.IsNotExist(err) {
		t.Fatal("a file was created outside the intent directory")
	}
}

func TestCopyTaskUploadsReplacesAShortCopy(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "tasks", "4", "main", "uploads")
	dst := filepath.Join(dir, "tasks", "4", "i9", "uploads")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "note.txt"), []byte("he"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := copyTaskUploadsToIntent(dir, 4, 9); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "note.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("kept a partial copy %q", got)
	}
}
