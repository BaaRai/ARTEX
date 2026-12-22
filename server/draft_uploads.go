package server

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
)

// draftUploadsPresent reports whether a create-task draft still has its staging
// directory. The id is the one the upload endpoint already accepted.
func draftUploadsPresent(dataDir, draftID string) error {
	if !safeChatID.MatchString(draftID) {
		return fmt.Errorf("invalid draft id")
	}
	info, err := os.Lstat(filepath.Join(dataDir, "drafts", draftID, "uploads"))
	if err != nil {
		return fmt.Errorf("staged uploads not found")
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("staged uploads not found")
	}
	return nil
}

// adoptDraftUploads copies a draft's staged files into the new task's main run
// directory and rewrites the description paths that pointed at the draft.
// Workers read uploads/<name> from their own run directory; the draft path is
// outside the task directory mounted into the worker.
func adoptDraftUploads(dataDir, draftID string, taskID int64, description string) (string, error) {
	if err := draftUploadsPresent(dataDir, draftID); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	srcDir := filepath.Join("drafts", draftID, "uploads")
	entries, err := fs.ReadDir(root.FS(), filepath.ToSlash(srcDir))
	if err != nil {
		return "", err
	}
	agent.EnsureRunDir(dataDir, taskID, 0)
	dstDir := filepath.Join("tasks", strconv.FormatInt(taskID, 10), "main", "uploads")
	if err := ensureRootRealDir(root, dstDir, 0o755); err != nil {
		return "", err
	}

	type replacement struct {
		from string
		to   string
	}
	var repls []replacement
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
			continue
		}
		src := filepath.Join(srcDir, name)
		info, err := root.Lstat(src)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		dst := filepath.Join(dstDir, name)
		if err := copyRootFile(root, src, dst); err != nil {
			return "", err
		}
		abs := filepath.Join(dataDir, "drafts", draftID, "uploads", name)
		repls = append(repls, replacement{from: abs, to: "uploads/" + name})
		if slash := filepath.ToSlash(abs); slash != abs {
			repls = append(repls, replacement{from: slash, to: "uploads/" + name})
		}
	}
	sort.Slice(repls, func(i, j int) bool { return len(repls[i].from) > len(repls[j].from) })
	for _, repl := range repls {
		description = strings.ReplaceAll(description, repl.from, repl.to)
	}
	return description, nil
}

// removeDraftUploads drops the staging directory after the task description
// that named those files has been stored.
func removeDraftUploads(dataDir, draftID string) error {
	if !safeChatID.MatchString(draftID) {
		return fmt.Errorf("invalid draft id")
	}
	return os.RemoveAll(filepath.Join(dataDir, "drafts", draftID))
}

func copyRootFile(root *os.Root, src, dst string) error {
	in, err := root.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := root.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = root.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = root.Remove(dst)
		return err
	}
	return nil
}
