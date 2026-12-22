package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
)

// copyTaskUploadsToIntent copies the task's uploaded files into one intent's
// run directory. File tools only read inside that directory, and each intent
// has its own, so a file left in main/uploads is invisible to the worker.
// Source and destination stay inside the task directory: a replaced parent
// directory is refused, and a file is published only after the copy finishes.
func copyTaskUploadsToIntent(base string, taskID, intentID int64) error {
	if intentID <= 0 {
		return nil
	}
	taskDir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	info, err := os.Lstat(taskDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("task directory is not a real directory")
	}
	root, err := os.OpenRoot(taskDir)
	if err != nil {
		return err
	}
	defer root.Close()

	srcDir := filepath.Join(mainRunDirName, "uploads")
	if err := requireRootRealDir(root, srcDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	entries, err := fs.ReadDir(root.FS(), filepath.ToSlash(srcDir))
	if err != nil {
		return err
	}
	intentDir := "i" + strconv.FormatInt(intentID, 10)
	if err := root.Mkdir(intentDir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := requireRootRealDir(root, intentDir); err != nil {
		return err
	}
	dstDir := filepath.Join(intentDir, "uploads")
	if err := ensureIntentUploadDir(root, dstDir); err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == "" || name == "." || name == ".." || filepath.Base(name) != name {
			continue
		}
		src := filepath.Join(srcDir, name)
		srcInfo, err := root.Lstat(src)
		if err != nil {
			return err
		}
		if !srcInfo.Mode().IsRegular() {
			continue
		}
		dst := filepath.Join(dstDir, name)
		if err := publishIntentUpload(root, src, dst, srcInfo.Size()); err != nil {
			return err
		}
	}
	return nil
}

func requireRootRealDir(root *os.Root, rel string) error {
	clean := filepath.Clean(rel)
	cur := ""
	for _, part := range splitRel(clean) {
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		fi, err := root.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return fmt.Errorf("path %q is not a real directory", cur)
		}
	}
	return nil
}

func splitRel(rel string) []string {
	var parts []string
	for _, part := range splitPath(rel) {
		if part == "" || part == "." {
			continue
		}
		parts = append(parts, part)
	}
	return parts
}

func splitPath(rel string) []string {
	return splitAny(filepath.ToSlash(rel), '/')
}

func splitAny(s string, sep byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts
}

func ensureIntentUploadDir(root *os.Root, rel string) error {
	if err := root.Mkdir(rel, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return requireRootRealDir(root, rel)
}

func publishIntentUpload(root *os.Root, src, dst string, srcSize int64) error {
	if fi, err := root.Lstat(dst); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("attachment destination %q is not a regular file", dst)
		}
		if fi.Size() == srcSize {
			return nil
		}
		if err := root.Remove(dst); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := dst + ".copying"
	_ = root.Remove(tmp)
	if err := copyRootRegular(root, src, tmp); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, dst); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return nil
}

func copyRootRegular(root *os.Root, src, dst string) error {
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
		return fmt.Errorf("attachment source %q is not a regular file", src)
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
