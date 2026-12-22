package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdoptDraftUploadsMovesFilesAndRewritesTheDescription(t *testing.T) {
	dir := t.TempDir()
	draft := filepath.Join(dir, "drafts", "draft-1", "uploads")
	if err := os.MkdirAll(draft, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(draft, "note.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(dir, "drafts", "draft-1", "uploads", "note.txt")
	desc := "read the attachment\n- " + old + " (5 B)"
	got, err := adoptDraftUploads(dir, "draft-1", 7, desc)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, old) || !strings.Contains(got, "uploads/note.txt") {
		t.Fatalf("description still points at the draft: %s", got)
	}
	body, err := os.ReadFile(filepath.Join(dir, "tasks", "7", "main", "uploads", "note.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello" {
		t.Fatalf("copied %q", body)
	}
	if err := removeDraftUploads(dir, "draft-1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "drafts", "draft-1")); !os.IsNotExist(err) {
		t.Fatalf("draft directory was left behind: %v", err)
	}
}

func TestAdoptDraftUploadsRewritesTheLongerNameFirst(t *testing.T) {
	dir := t.TempDir()
	draft := filepath.Join(dir, "drafts", "draft-3", "uploads")
	if err := os.MkdirAll(draft, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"note.txt", "note.txt.bak"} {
		if err := os.WriteFile(filepath.Join(draft, name), []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	short := filepath.Join(dir, "drafts", "draft-3", "uploads", "note.txt")
	long := filepath.Join(dir, "drafts", "draft-3", "uploads", "note.txt.bak")
	got, err := adoptDraftUploads(dir, "draft-3", 9, short+"\n"+long)
	if err != nil {
		t.Fatal(err)
	}
	if got != "uploads/note.txt\nuploads/note.txt.bak" {
		t.Fatalf("rewritten description %q", got)
	}
}

func TestAdoptDraftUploadsSkipsASymlink(t *testing.T) {
	dir := t.TempDir()
	draft := filepath.Join(dir, "drafts", "draft-2", "uploads")
	if err := os.MkdirAll(draft, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(draft, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := adoptDraftUploads(dir, "draft-2", 8, "see the link"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", "8", "main", "uploads", "link.txt")); !os.IsNotExist(err) {
		t.Fatal("a symlink was copied into the task")
	}
}

func TestAdoptDraftUploadsCopiesOnlyNamedFiles(t *testing.T) {
	dir := t.TempDir()
	draft := filepath.Join(dir, "drafts", "draft-4", "uploads")
	if err := os.MkdirAll(draft, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(draft, "keep.txt"), []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(draft, "drop.txt"), []byte("drop"), 0o644); err != nil {
		t.Fatal(err)
	}
	named := filepath.Join(dir, "drafts", "draft-4", "uploads", "keep.txt")
	if _, err := adoptDraftUploads(dir, "draft-4", 3, "see "+named); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", "3", "main", "uploads", "keep.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", "3", "main", "uploads", "drop.txt")); !os.IsNotExist(err) {
		t.Fatal("an unnamed draft file was copied")
	}
}

func TestClaimDraftOwnerRejectsAnotherUser(t *testing.T) {
	dir := t.TempDir()
	if err := claimDraftOwner(dir, "draft-5", 11); err != nil {
		t.Fatal(err)
	}
	if err := claimDraftOwner(dir, "draft-5", 11); err != nil {
		t.Fatal(err)
	}
	if err := claimDraftOwner(dir, "draft-5", 12); err == nil {
		t.Fatal("expected another user to be rejected")
	}
	if err := draftOwnedBy(dir, "draft-5", 12); err == nil {
		t.Fatal("expected adoption by another user to be rejected")
	}
}

func TestDraftUploadsPresentRejectsAMissingDraft(t *testing.T) {
	if err := draftUploadsPresent(t.TempDir(), "missing"); err == nil {
		t.Fatal("expected a missing draft to be rejected")
	}
	if err := draftUploadsPresent(t.TempDir(), "../draft"); err == nil {
		t.Fatal("expected a draft id with a path to be rejected")
	}
}
