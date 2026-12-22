package server

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Autumn-27/artex/agent"
)

const (
	draftOwnerFile = "owner"
	draftAdoptFile = "adopting"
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

func draftDir(dataDir, draftID string) string {
	return filepath.Join(dataDir, "drafts", draftID)
}

// claimDraftOwner records the authenticated uploader on first use and rejects a
// later upload from anyone else. The owner file sits beside uploads/, so it is
// never copied into a task.
func claimDraftOwner(dataDir, draftID string, userID int64) error {
	if !safeChatID.MatchString(draftID) {
		return fmt.Errorf("invalid draft id")
	}
	if err := os.MkdirAll(draftDir(dataDir, draftID), 0o755); err != nil {
		return err
	}
	path := filepath.Join(draftDir(dataDir, draftID), draftOwnerFile)
	want := strconv.FormatInt(userID, 10)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err == nil {
		_, writeErr := f.WriteString(want)
		closeErr := f.Close()
		if writeErr != nil {
			return writeErr
		}
		return closeErr
	}
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	got, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(got)) != want {
		return fmt.Errorf("draft belongs to another user")
	}
	return nil
}

func draftOwnedBy(dataDir, draftID string, userID int64) error {
	got, err := os.ReadFile(filepath.Join(draftDir(dataDir, draftID), draftOwnerFile))
	if err != nil {
		return fmt.Errorf("staged uploads not found")
	}
	if strings.TrimSpace(string(got)) != strconv.FormatInt(userID, 10) {
		return fmt.Errorf("draft belongs to another user")
	}
	return nil
}

func draftUploadLocked(dataDir, draftID string) bool {
	_, err := os.Lstat(filepath.Join(draftDir(dataDir, draftID), draftAdoptFile))
	return err == nil
}

func lockDraftUploads(dataDir, draftID string) error {
	path := filepath.Join(draftDir(dataDir, draftID), draftAdoptFile)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("draft upload is being attached to a task")
		}
		return err
	}
	return f.Close()
}

func unlockDraftUploads(dataDir, draftID string) error {
	err := os.Remove(filepath.Join(draftDir(dataDir, draftID), draftAdoptFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// guardStagingDraft refuses an upload while the draft is being adopted, and
// binds the draft to the authenticated uploader when the request has a session.
func (s *Server) guardStagingDraft(r *http.Request, draftID string) (int, string) {
	if draftUploadLocked(s.m.dir, draftID) {
		return http.StatusConflict, "draft upload is being attached to a task"
	}
	p, ok := requestPrincipal(r)
	if !ok {
		return 0, ""
	}
	if err := claimDraftOwner(s.m.dir, draftID, p.UserID); err != nil {
		if err.Error() == "draft belongs to another user" {
			return http.StatusForbidden, err.Error()
		}
		return http.StatusInternalServerError, err.Error()
	}
	if draftUploadLocked(s.m.dir, draftID) {
		return http.StatusConflict, "draft upload is being attached to a task"
	}
	return 0, ""
}

func draftFileNamed(description, dataDir, draftID, name string) bool {
	abs := filepath.Join(dataDir, "drafts", draftID, "uploads", name)
	if strings.Contains(description, abs) {
		return true
	}
	if slash := filepath.ToSlash(abs); slash != abs && strings.Contains(description, slash) {
		return true
	}
	return containsUploadName(description, name)
}

func containsUploadName(description, name string) bool {
	needle := "uploads/" + name
	for {
		i := strings.Index(description, needle)
		if i < 0 {
			return false
		}
		end := i + len(needle)
		if end == len(description) || !uploadNameChar(rune(description[end])) {
			return true
		}
		description = description[i+1:]
	}
}

func uploadNameChar(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || r == '.' || r == '_' || r == '-'
}

// adoptDraftUploads copies the draft files named in the description into the
// new task's main run directory and rewrites those paths. Workers read
// uploads/<name> from their own run directory; the draft path is outside the
// task directory mounted into the worker.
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
	if err := verifyRootRealDir(root, srcDir); err != nil {
		return "", err
	}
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
		if !draftFileNamed(description, dataDir, draftID, name) {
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
	opened, err := in.Stat()
	if err != nil {
		return err
	}
	if !opened.Mode().IsRegular() {
		return fmt.Errorf("staged upload %q is not a regular file", src)
	}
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
