//go:build unix

package gitpolicy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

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

// lstatNoFollow stats the component name inside the directory already open as
// fd, without following it, and reports ErrSymlink when the name is a link.
//
// The symlink test cannot be folded into the openat() in openWalk: when
// O_DIRECTORY is set, Linux reports ENOTDIR for a symbolic link instead of
// ELOOP, so an intermediate link surfaces as a plain "not a directory" failure
// rather than as the symlink that discovery is documented to refuse. Lstat'ing
// first also means a link is refused before ".." is allowed to traverse it.
func lstatNoFollow(fd int, dir, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return openErr(err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %s", ErrSymlink, filepath.Join(dir, name))
	}
	return nil
}

func openDir(dir string) (int, error) {
	return openWalk(dir, true)
}

func openWalk(path string, mustDir bool) (int, error) {
	if !filepath.IsAbs(path) {
		wd, err := os.Getwd()
		if err != nil {
			return -1, err
		}
		path = rawJoin(wd, path)
	}
	root, parts := rawPathParts(path)
	if root == "" {
		root = string(filepath.Separator)
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return -1, openErr(err)
	}
	cur := root
	for i, p := range parts {
		if p == "." {
			continue
		}
		last := i == len(parts)-1
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK
		if !last || mustDir {
			flags |= unix.O_DIRECTORY
		}
		if err := lstatNoFollow(fd, cur, p); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		nfd, err := unix.Openat(fd, p, flags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return -1, openErr(err)
		}
		fd = nfd
		cur = filepath.Join(cur, p)
	}
	return fd, nil
}

func resolveNoFollow(path string) (string, error) {
	fd, err := openDir(path)
	if err != nil {
		return "", err
	}
	_ = unix.Close(fd)
	if !filepath.IsAbs(path) {
		path = rawJoin(".", path)
	}
	return filepath.Clean(path), nil
}

func resolveNoFollowJoin(base, path string) (string, error) {
	fd, err := openWalk(rawJoin(base, path), true)
	if err != nil {
		return "", err
	}
	_ = unix.Close(fd)
	return filepath.Clean(rawJoin(base, path)), nil
}

func refuseSymlinkPath(path string) error {
	fd, err := openWalk(path, false)
	if err != nil {
		return err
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
	// O_NONBLOCK keeps a FIFO at this name from blocking the open before the
	// regular-file check below can reject it.
	ffd, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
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
	fd, err := openDir(dir)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return openErr(err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return fmt.Errorf("%w: %s", ErrSymlink, filepath.Join(dir, name))
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("gitpolicy: %s is not a regular file", name)
	}
	perm := uint32(st.Mode & 0o7777)

	// Write a sibling temporary file and rename it over the original only
	// after the full content is on disk, so a failed write cannot truncate the
	// user's config.
	tmp := ""
	ffd := -1
	for attempt := 0; attempt < 8; attempt++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return err
		}
		tmp = "." + name + ".artex-" + hex.EncodeToString(rnd[:])
		ffd, err = unix.Openat(fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW, perm)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EEXIST) {
			return openErr(err)
		}
	}
	if ffd < 0 {
		return fmt.Errorf("gitpolicy: could not create a temporary file for %s", name)
	}
	cleanup := func() { _ = unix.Unlinkat(fd, tmp, 0) }
	if os.Geteuid() == 0 {
		if err := unix.Fchown(ffd, int(st.Uid), int(st.Gid)); err != nil {
			_ = unix.Close(ffd)
			cleanup()
			return err
		}
	}
	if err := unix.Fchmod(ffd, perm); err != nil {
		_ = unix.Close(ffd)
		cleanup()
		return err
	}
	f := os.NewFile(uintptr(ffd), tmp)
	n, err := f.Write(data)
	if err != nil || n != len(data) {
		_ = f.Close()
		cleanup()
		if err != nil {
			return err
		}
		return io.ErrShortWrite
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := unix.Renameat(fd, tmp, fd, name); err != nil {
		cleanup()
		return err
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
