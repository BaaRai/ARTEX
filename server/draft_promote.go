package server

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// stagedUploadPath matches a pre-task staging path in a task description:
// <workDir>/drafts/<draftID>/uploads/<name>. The draft id is the same safe
// charset chatUpload accepts, and the name stops at the first separator, quote,
// bracket or whitespace so a sentence around the path is left alone.
func stagedUploadPath(workDir string) *regexp.Regexp {
	prefix := regexp.QuoteMeta(filepath.Join(workDir, "drafts") + string(filepath.Separator))
	return regexp.MustCompile(prefix + `([A-Za-z0-9_-]+)/uploads/([^/\s"'` + "`" + `),\]\[]+)`)
}

// promoteStagedUploads copies the files a description references out of the
// pre-task staging area into the task's run directory and rewrites the paths to
// the form the worker can reach.
//
// The new-task form attaches files before the task exists, so chatUpload stages
// them under <workDir>/drafts/<draftID>/uploads/ and the form writes that
// absolute path into the description. A worker only mounts its own task
// directory at /workspace, so that staging path does not exist for it and the
// task runs on without the file. Promoting into the run directory puts the file
// where the task-scoped upload path already puts attachments, and the rewritten
// path is inside /workspace, which Bash reaches.
//
// Mounting drafts/ into every worker was the alternative and is worse: it would
// show every draft of every task to every worker, where promotion keeps the file
// inside the run directory the task already owns.
//
// A file that cannot be promoted (gone, not a regular file, too large, unreadable)
// keeps its original path in the description and is reported in the returned
// error; the task itself is not failed, because a missing attachment must not
// lose the task.
func (s *Server) promoteStagedUploads(taskID int64, description string) (string, error) {
	if s == nil || s.m == nil || s.m.dir == "" || !strings.Contains(description, "drafts") {
		return description, nil
	}
	re := stagedUploadPath(s.m.dir)
	if !re.MatchString(description) {
		return description, nil
	}
	root, err := os.OpenRoot(s.m.dir)
	if err != nil {
		return description, fmt.Errorf("open workspace root: %w", err)
	}
	defer root.Close()
	destDir := filepath.Join(agent.EnsureRunDir(s.m.dir, taskID, 0), "uploads")
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return description, fmt.Errorf("create uploads directory: %w", err)
	}
	var failures []string
	out := re.ReplaceAllStringFunc(description, func(match string) string {
		sub := re.FindStringSubmatch(match)
		draftID, name := sub[1], sub[2]
		if name == "." || name == ".." || strings.Contains(name, string(filepath.Separator)) {
			return match
		}
		if err := copyStagedUpload(root, filepath.Join("drafts", draftID, "uploads", name), filepath.Join(destDir, name)); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", name, err))
			return match
		}
		// /workspace is the task directory in the worker; main is the main
		// agent's run directory, which is where the file now is.
		return "/workspace/main/uploads/" + name
	})
	if len(failures) > 0 {
		return out, fmt.Errorf("some attachments could not be promoted: %s", strings.Join(failures, "; "))
	}
	return out, nil
}

// copyStagedUpload copies one staged file to its destination, refusing anything
// that is not a regular file and anything over the upload limit. Both paths are
// resolved through the workspace root, so a symlink inside the draft that points
// outside the workspace is refused rather than followed.
func copyStagedUpload(root *os.Root, relSrc, dest string) error {
	f, err := root.Open(relSrc)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("not a regular file")
	}
	if fi.Size() > maxChatUpload {
		return fmt.Errorf("larger than the %d-byte upload limit", int64(maxChatUpload))
	}
	dst, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, io.LimitReader(f, maxChatUpload)); err != nil {
		dst.Close()
		os.Remove(dest)
		return err
	}
	return dst.Close()
}

// promoteTaskUploads promotes staged uploads for a freshly created task and
// persists the rewritten description, so the text every worker reads names a
// path the worker can reach.
func (s *Server) promoteTaskUploads(taskID int64, description string) string {
	rewritten, err := s.promoteStagedUploads(taskID, description)
	if err != nil {
		log.Printf("[task] #%d: promoting staged uploads: %v", taskID, err)
	}
	if rewritten == description {
		return description
	}
	if s.m.pg != nil {
		if err := s.m.pg.UpdateTaskDescription(taskID, rewritten); err != nil {
			log.Printf("[task] #%d: saving the rewritten description: %v", taskID, err)
			return description
		}
	}
	return rewritten
}
