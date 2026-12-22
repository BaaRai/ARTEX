package server

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func newStagedServer(t *testing.T) (*Server, string) {
	t.Helper()
	dir := t.TempDir()
	return &Server{m: &Manager{dir: dir}}, dir
}

// A file attached in the new-task form is staged under drafts/<id>/uploads, and
// the description carries that absolute path. The worker only mounts its own
// task directory, so the file has to move into the run directory and the path
// has to be rewritten to one inside /workspace.
func TestPromoteStagedUploadsCopiesIntoTheRunDirectory(t *testing.T) {
	s, dir := newStagedServer(t)
	staged := filepath.Join(dir, "drafts", "dr_ab12", "uploads", "report.txt")
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("quarterly numbers"), 0o644); err != nil {
		t.Fatal(err)
	}
	description := "Analyse the attached file " + staged + " and summarise it."

	out, err := s.promoteStagedUploads(7, description)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if strings.Contains(out, staged) {
		t.Fatalf("staging path survived: %s", out)
	}
	if !strings.Contains(out, "/workspace/main/uploads/report.txt") {
		t.Fatalf("rewritten path missing: %s", out)
	}
	if !strings.HasPrefix(out, "Analyse the attached file ") || !strings.HasSuffix(out, " and summarise it.") {
		t.Fatalf("surrounding text was rewritten: %s", out)
	}
	got, err := os.ReadFile(filepath.Join(dir, "tasks", "7", "main", "uploads", "report.txt"))
	if err != nil {
		t.Fatalf("promoted file missing: %v", err)
	}
	if string(got) != "quarterly numbers" {
		t.Fatalf("promoted content = %q", got)
	}
}

// A description that names no staging path is returned untouched, and nothing is
// created under tasks/.
func TestPromoteStagedUploadsLeavesOrdinaryDescriptionsAlone(t *testing.T) {
	s, dir := newStagedServer(t)
	description := "Scan https://target.lab.local/api and report the findings."
	out, err := s.promoteStagedUploads(9, description)
	if err != nil {
		t.Fatalf("promote: %v", err)
	}
	if out != description {
		t.Fatalf("description rewritten: %s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks")); !os.IsNotExist(err) {
		t.Fatalf("a run directory was created for a description with no attachment")
	}
}

// A staged path whose file is gone, or that names a directory, keeps its original
// text and is reported: the task must still be created, but the operator has to
// know the attachment did not come along.
func TestPromoteStagedUploadsReportsWhatItCouldNotPromote(t *testing.T) {
	s, dir := newStagedServer(t)
	missing := filepath.Join(dir, "drafts", "dr_x", "uploads", "gone.txt")
	if err := os.MkdirAll(filepath.Dir(missing), 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := s.promoteStagedUploads(11, "see "+missing)
	if err == nil {
		t.Fatal("a missing attachment was reported as promoted")
	}
	if out != "see "+missing {
		t.Fatalf("a path that could not be promoted was rewritten: %s", out)
	}
}

// A symlink staged in the draft that points outside the workspace is not
// followed: the workspace root refuses it, the path stays as it was, and no copy
// of the outside file appears in the run directory.
func TestPromoteStagedUploadsRefusesASymlinkOutOfTheWorkspace(t *testing.T) {
	s, dir := newStagedServer(t)
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("not yours"), 0o600); err != nil {
		t.Fatal(err)
	}
	uploads := filepath.Join(dir, "drafts", "dr_sym", "uploads")
	if err := os.MkdirAll(uploads, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(uploads, "link.txt")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	out, err := s.promoteStagedUploads(13, "see "+filepath.Join(uploads, "link.txt"))
	if err == nil {
		t.Fatal("a symlink out of the workspace was promoted")
	}
	if out != "see "+filepath.Join(uploads, "link.txt") {
		t.Fatalf("path rewritten despite the refusal: %s", out)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "tasks", "13", "main", "uploads", "link.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("the outside file was copied into the run directory")
	}
}

// The rewritten description has to reach the database: a later worker reads the
// task row, not the value this process happened to hold at creation time.
func TestPromoteTaskUploadsPersistsTheRewrittenDescriptionPG(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dir := t.TempDir()
	s := &Server{m: &Manager{pg: d, dir: dir}}
	staged := filepath.Join(dir, "drafts", "dr_pg1", "uploads", "evidence.txt")
	if err := os.MkdirAll(filepath.Dir(staged), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("rows"), 0o644); err != nil {
		t.Fatal(err)
	}
	pt, err := d.CreateTask("read "+staged, "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM tasks WHERE id=$1`, pt.ID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, pt.ExplorationID)
	})
	if got := s.promoteTaskUploads(pt.ID, pt.Description); !strings.Contains(got, "/workspace/main/uploads/evidence.txt") {
		t.Fatalf("returned description = %q", got)
	}
	stored, err := d.GetTask(pt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stored.Description, "/workspace/main/uploads/evidence.txt") || strings.Contains(stored.Description, "drafts") {
		t.Fatalf("stored description = %q", stored.Description)
	}
	if _, err := os.Stat(filepath.Join(dir, "tasks", strconv.FormatInt(pt.ID, 10), "main", "uploads", "evidence.txt")); err != nil {
		t.Fatalf("promoted file missing: %v", err)
	}
	// The exploration root carries the description the planner and worker read,
	// so it has to move with the task row.
	rootDesc, _, err := d.Exploration(pt.ExplorationID).Root()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rootDesc, "/workspace/main/uploads/evidence.txt") || strings.Contains(rootDesc, "drafts") {
		t.Fatalf("exploration description = %q", rootDesc)
	}
}
