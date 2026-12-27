package server

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// migrateStagingUploads moves files uploaded during pre-task ("staging") creation
// into the new task's own run directory and rewrites their absolute paths in the
// seed text, so the sandboxed worker — whose file tools are confined to its run
// directory and whose sandbox only mounts that run directory — can actually read
// them.
//
// Attachments added while composing a task are uploaded with scope=staging (see
// chatUpload), which stores them in <dataDir>/drafts/<draftID>/uploads/ and bakes
// their ABSOLUTE paths into the task description/goal. Those files are never moved
// into <dataDir>/tasks/<id>/main/uploads/, so without this the worker cannot reach
// them ("outside the working directory" / "No such file" in the sandbox) and the
// recon data the operator attached is effectively invisible to the agent.
//
// It mutates *description and *goal in place to point at the new location and
// persists the rewritten text, so the seed, the UI and any later reseed all use
// the live paths. Best-effort and non-fatal: on any error it logs and leaves the
// originals in place (the pre-existing, already-broken behaviour). A task created
// without staging uploads matches nothing and is left completely untouched.
func (s *Server) migrateStagingUploads(t *Task, description, goal *string) {
	sep := string(filepath.Separator)
	draftPrefix := filepath.Join(s.m.dir, "drafts") + sep
	re := regexp.MustCompile(regexp.QuoteMeta(draftPrefix) + `([A-Za-z0-9_-]+)` + regexp.QuoteMeta(sep+"uploads"))

	draftIDs := map[string]bool{}
	for _, f := range []*string{description, goal} {
		if f == nil {
			continue
		}
		for _, m := range re.FindAllStringSubmatch(*f, -1) {
			draftIDs[m[1]] = true
		}
	}
	if len(draftIDs) == 0 {
		return
	}

	taskNum, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	base := agent.EnsureRunDir(s.m.dir, taskNum, 0) // <dataDir>/tasks/<id>/main
	relBase, err := filepath.Rel(s.m.dir, base)
	if err != nil || relBase == "." || relBase == ".." || strings.HasPrefix(relBase, ".."+sep) || filepath.IsAbs(relBase) {
		log.Printf("[task] staging-upload migration: bad run dir for task %s", t.ID)
		return
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		log.Printf("[task] staging-upload migration: open root: %v", err)
		return
	}
	defer root.Close()
	dstRel := filepath.Join(relBase, "uploads")
	if err := ensureRootRealDir(root, dstRel, 0o755); err != nil {
		log.Printf("[task] staging-upload migration: create %s: %v", dstRel, err)
		return
	}

	migrated := false
	for id := range draftIDs {
		if !safeChatID.MatchString(id) {
			continue
		}
		srcRel := filepath.Join("drafts", id, "uploads")
		n, err := copyRootDirFlat(root, srcRel, dstRel)
		if err != nil {
			// Already migrated, cleaned up, or unreadable: leave the reference as
			// it is rather than rewrite it to a path with no file behind it.
			log.Printf("[task] staging-upload migration: copy drafts/%s: %v", id, err)
			continue
		}
		oldAbs := filepath.Join(s.m.dir, "drafts", id, "uploads")
		newAbs := filepath.Join(base, "uploads")
		if description != nil {
			*description = strings.ReplaceAll(*description, oldAbs, newAbs)
		}
		if goal != nil {
			*goal = strings.ReplaceAll(*goal, oldAbs, newAbs)
		}
		migrated = true
		log.Printf("[task] task %s: migrated %d staging upload(s) from drafts/%s into %s", t.ID, n, id, dstRel)
	}
	if !migrated {
		return
	}
	// Update the in-memory task too: the DTO the UI reads and any context the
	// agent composes from t.Description/t.Goal must show the live paths, not the
	// now-moved drafts ones. Safe without a lock: migrateStagingUploads runs in
	// createTask before launchTask, so the task's engine has not started yet.
	t.Description = *description
	t.Goal = *goal
	if _, err := s.m.PG().Exec(`UPDATE tasks SET description=$1, goal=$2 WHERE id=$3`, *description, *goal, taskNum); err != nil {
		log.Printf("[task] staging-upload migration: persist rewritten paths for task %s: %v", t.ID, err)
	}
}

// copyRootDirFlat copies the regular files directly inside srcRel into dstRel,
// all confined to root. Symlinks and sub-directories are skipped: staging
// uploads are a flat set of files (chatUpload writes only flat regular files),
// and skipping keeps a crafted entry from steering the copy out of the tree.
// Existing destination files are overwritten (a fresh task's uploads dir is
// empty, so this only matters if the same name arrives from two drafts).
func copyRootDirFlat(root *os.Root, srcRel, dstRel string) (int, error) {
	d, err := root.Open(srcRel)
	if err != nil {
		return 0, err
	}
	names, err := d.Readdirnames(-1)
	d.Close()
	if err != nil {
		return 0, err
	}
	copied := 0
	for _, name := range names {
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		srcPath := filepath.Join(srcRel, name)
		fi, err := root.Lstat(srcPath)
		if err != nil {
			return copied, err
		}
		if !fi.Mode().IsRegular() {
			continue
		}
		if err := copyRootFile(root, srcPath, filepath.Join(dstRel, name)); err != nil {
			return copied, err
		}
		copied++
	}
	return copied, nil
}

// copyRootFile copies one regular file from srcRel to dstRel, both confined to root.
func copyRootFile(root *os.Root, srcRel, dstRel string) error {
	in, err := root.Open(srcRel)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := root.OpenFile(dstRel, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}
