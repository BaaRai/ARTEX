package agent

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

// copyTaskUploadsToIntent copies the task's uploaded files into one intent's
// run directory. File tools only read inside that directory, and each intent
// has its own, so a file left in main/uploads is invisible to the worker.
// An existing file of the same name is left alone.
func copyTaskUploadsToIntent(base string, taskID, intentID int64) error {
	if intentID <= 0 {
		return nil
	}
	taskDir := filepath.Join(base, "tasks", strconv.FormatInt(taskID, 10))
	srcDir := filepath.Join(taskDir, mainRunDirName, "uploads")
	entries, err := os.ReadDir(srcDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	dstDir := filepath.Join(taskDir, "i"+strconv.FormatInt(intentID, 10), "uploads")
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			continue
		}
		dst := filepath.Join(dstDir, entry.Name())
		if _, err := os.Lstat(dst); err == nil {
			continue
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := copyFile(filepath.Join(srcDir, entry.Name()), dst); err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}
