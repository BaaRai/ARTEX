//go:build !unix

package gitpolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func readNoFollow(dir, name string) ([]byte, error) {
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", ErrSymlink, p)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("gitpolicy: %s is not a regular file", name)
	}
	return os.ReadFile(p)
}

func writeNoFollow(dir, name string, data []byte) error {
	p := filepath.Join(dir, name)
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlink, p)
	}
	return os.WriteFile(p, data, fi.Mode().Perm())
}

func disableHooks(gitDir string) (bool, error) {
	hooksPath := filepath.Join(gitDir, "hooks")
	fi, err := os.Lstat(hooksPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("%w: %s", ErrSymlink, hooksPath)
	}
	if !fi.IsDir() {
		return false, fmt.Errorf("gitpolicy: hooks is not a directory")
	}
	entries, err := os.ReadDir(hooksPath)
	if err != nil {
		return false, err
	}
	var hostile []string
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." || strings.HasSuffix(name, ".sample") {
			continue
		}
		hostile = append(hostile, name)
	}
	if len(hostile) == 0 {
		return false, nil
	}
	off := hooksPath + ".artex-off"
	if _, err := os.Lstat(off); os.IsNotExist(err) {
		if err := os.Rename(hooksPath, off); err != nil {
			return false, err
		}
		return true, nil
	}
	for _, name := range hostile {
		p := filepath.Join(hooksPath, name)
		st, err := os.Lstat(p)
		if err != nil {
			return false, err
		}
		if st.IsDir() {
			return false, fmt.Errorf("gitpolicy: hooks/%s is a directory", name)
		}
		// Remove deletes a symlink itself and does not follow it.
		if err := os.Remove(p); err != nil {
			return false, err
		}
	}
	return true, nil
}
