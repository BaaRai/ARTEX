//go:build !unix

package gitpolicy

import (
	"fmt"
	"io"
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

func resolveNoFollowJoin(base, path string) (string, error) {
	return walkNoFollow(rawJoin(base, path))
}

func refuseSymlinkPath(path string) error {
	_, err := walkNoFollow(path)
	return err
}

func walkNoFollow(path string) (string, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return "", err
		}
		path = rawJoin(wd, path)
	}
	cur, parts := rawPathParts(path)
	if cur == "" {
		cur = string(filepath.Separator)
	}
	for _, p := range parts {
		if p == "." {
			continue
		}
		if p == ".." {
			cur = filepath.Dir(cur)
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
	return filepath.Clean(cur), nil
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
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxGitPolicyMetadataBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxGitPolicyMetadataBytes {
		return nil, fmt.Errorf("gitpolicy: %s is larger than %d bytes", name, maxGitPolicyMetadataBytes)
	}
	return data, nil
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
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("gitpolicy: %s is not a regular file", name)
	}
	// Replace the file only after the temporary sibling is complete, so a
	// failed write cannot truncate the original config.
	tmp, err := os.CreateTemp(dir, "."+name+".artex-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if n, err := tmp.Write(data); err != nil || n != len(data) {
		_ = tmp.Close()
		cleanup()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if err := tmp.Chmod(fi.Mode().Perm()); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, p); err != nil {
		cleanup()
		return err
	}
	return nil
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
