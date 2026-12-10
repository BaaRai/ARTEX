//go:build unix

package gitpolicy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

func openErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, unix.ENOENT):
		return os.ErrNotExist
	case errors.Is(err, unix.ELOOP):
		return ErrSymlink
	default:
		return err
	}
}

func openDir(dir string) (int, error) {
	return openWalk(dir, true)
}

func openWalk(path string, mustDir bool) (int, error) {
	path = filepath.Clean(path)
	var fd int
	var err error
	if filepath.IsAbs(path) {
		fd, err = unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	} else {
		fd, err = unix.Open(".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	}
	if err != nil {
		return -1, openErr(err)
	}
	parts := strings.Split(path, string(os.PathSeparator))
	for i, p := range parts {
		if p == "" || p == "." {
			continue
		}
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW
		if !last || mustDir {
			flags |= unix.O_DIRECTORY
		}
		nfd, err := unix.Openat(fd, p, flags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, openErr(err)
		}
		fd = nfd
	}
	return fd, nil
}

func resolveNoFollow(path string) (string, error) {
	fd, err := openDir(path)
	if err != nil {
		return "", err
	}
	_ = unix.Close(fd)
	return filepath.Clean(path), nil
}

func refuseSymlinkPath(path string) error {
	path = filepath.Clean(path)
	var fd int
	var err error
	if filepath.IsAbs(path) {
		fd, err = unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	} else {
		fd, err = unix.Open(".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	}
	if err != nil {
		return openErr(err)
	}
	built := path[:0]
	if filepath.IsAbs(path) {
		built = "/"
	} else {
		built = "."
	}
	for _, p := range strings.Split(path, string(os.PathSeparator)) {
		if p == "" || p == "." {
			continue
		}
		var st unix.Stat_t
		if err := unix.Fstatat(fd, p, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			_ = unix.Close(fd)
			return openErr(err)
		}
		child := filepath.Join(built, p)
		if st.Mode&unix.S_IFMT == unix.S_IFLNK {
			_ = unix.Close(fd)
			return fmt.Errorf("%w: %s", ErrSymlink, child)
		}
		nfd, err := unix.Openat(fd, p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
		if err != nil {
			_ = unix.Close(fd)
			if errors.Is(err, unix.ENOTDIR) {
				return nil
			}
			return openErr(err)
		}
		_ = unix.Close(fd)
		fd = nfd
		built = child
	}
	_ = unix.Close(fd)
	return nil
}

func walkNoFollowDirs(root string, fn func(string) error) error {
	fd, err := openDir(root)
	if err != nil {
		return err
	}
	_ = unix.Close(fd)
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
	fd, err := openDir(dir)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	ffd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, openErr(err)
	}
	f := os.NewFile(uintptr(ffd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("gitpolicy: %s is not a regular file", name)
	}
	return io.ReadAll(f)
}

func writeNoFollow(dir, name string, data []byte) error {
	fd, err := openDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	ffd, err := unix.Openat(fd, name, unix.O_WRONLY|unix.O_TRUNC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return openErr(err)
	}
	f := os.NewFile(uintptr(ffd), name)
	defer f.Close()
	n, err := f.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func disableHooks(gitDir string) (bool, error) {
	parent, err := openDir(gitDir)
	if err != nil {
		return false, err
	}
	defer unix.Close(parent)
	hfd, err := unix.Openat(parent, "hooks", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, openErr(err)
	}
	unix.Close(hfd)

	entries, err := os.ReadDir(filepath.Join(gitDir, "hooks"))
	if err != nil {
		return false, err
	}
	var hostile []string
	for _, e := range entries {
		name := e.Name()
		if name == "." || name == ".." || stringsHasSample(name) {
			continue
		}
		hostile = append(hostile, name)
	}
	if len(hostile) == 0 {
		return false, nil
	}
	var st unix.Stat_t
	err = unix.Fstatat(parent, "hooks.artex-off", &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		if err := unix.Renameat(parent, "hooks", parent, "hooks.artex-off"); err != nil {
			return false, err
		}
		return true, nil
	}
	if err != nil {
		return false, err
	}
	hooksFd, err := unix.Openat(parent, "hooks", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return false, openErr(err)
	}
	defer unix.Close(hooksFd)
	for _, name := range hostile {
		if err := unix.Fstatat(hooksFd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return false, err
		}
		if st.Mode&unix.S_IFMT == unix.S_IFDIR {
			return false, fmt.Errorf("gitpolicy: hooks/%s is a directory", name)
		}
		if err := unix.Unlinkat(hooksFd, name, 0); err != nil {
			return false, err
		}
	}
	return true, nil
}

func stringsHasSample(name string) bool {
	return len(name) >= len(".sample") && name[len(name)-len(".sample"):] == ".sample"
}
