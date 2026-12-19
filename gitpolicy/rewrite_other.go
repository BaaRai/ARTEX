//go:build !unix

package gitpolicy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func resolveNoFollow(path string) (string, error) {
	out, err := walkNoFollow(path)
	if err != nil {
		return "", err
	}
	return out, nil
}

func refuseSymlinkPath(path string) error {
	_, err := walkNoFollow(path)
	return err
}

func walkNoFollow(path string) (string, error) {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = filepath.Join(wd, path)
	}
	vol := filepath.VolumeName(path)
	cur := vol + string(filepath.Separator)
	rest := path[len(cur):]
	if rest == path {
		cur = string(filepath.Separator)
		rest = strings.TrimPrefix(path, cur)
	}
	if rest == "" {
		return filepath.Clean(cur), nil
	}
	for _, p := range strings.Split(rest, string(filepath.Separator)) {
		if p == "" || p == "." {
			continue
		}
		next := filepath.Join(cur, p)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("%w: %s", ErrSymlink, next)
		}
		cur = next
	}
	return cur, nil
}

func walkNoFollowDirs(root string, fn func(string) error) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, e := range entries {
		child := filepath.Join(root, e.Name())
		fi, err := os.Lstat(child)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, child)
		}
		if !fi.IsDir() {
			continue
		}
		if err := fn(child); err != nil {
			return err
		}
		if err := walkNoFollowDirs(child, fn); err != nil {
			return err
		}
	}
	return nil
}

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
