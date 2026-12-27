//go:build linux

package server

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	posixACLAccessXattr  = "system.posix_acl_access"
	posixACLDefaultXattr = "system.posix_acl_default"
)

func copySpecialRootEntry(srcParent *os.Root, srcName string, dstRoot *os.Root, name, _ string, mode fs.FileMode, meta archiveEntryMeta) error {
	var kind uint32
	switch {
	case mode&os.ModeNamedPipe != 0:
		kind = unix.S_IFIFO
	case mode&os.ModeSocket != 0:
		kind = unix.S_IFSOCK
	case mode&os.ModeDevice != 0:
		if mode&os.ModeCharDevice != 0 {
			kind = unix.S_IFCHR
		} else {
			kind = unix.S_IFBLK
		}
	default:
		return fmt.Errorf("unsupported file mode %s", mode)
	}
	srcDir, err := srcParent.Open(".")
	if err != nil {
		return err
	}
	defer srcDir.Close()
	dstDir, err := dstRoot.Open(".")
	if err != nil {
		return err
	}
	err = unix.Mknodat(int(dstDir.Fd()), name, kind|0o600, meta.dev)
	if err != nil {
		_ = dstDir.Close()
		return err
	}
	if err := chownRootEntry(dstRoot, name, meta); err != nil {
		_ = dstDir.Close()
		return err
	}
	srcProc := fmt.Sprintf("/proc/self/fd/%d/%s", int(srcDir.Fd()), srcName)
	dstProc := fmt.Sprintf("/proc/self/fd/%d/%s", int(dstDir.Fd()), name)
	aclErr := copyPathXattr(srcProc, dstProc, posixACLAccessXattr)
	closeErr := dstDir.Close()
	if err := errors.Join(aclErr, closeErr); err != nil {
		return err
	}
	if err := dstRoot.Chmod(name, preserveEntryMode(mode)); err != nil {
		return err
	}
	return setRootEntryTimes(dstRoot, name, meta)
}

func isMissingXattrErr(err error) bool {
	return errors.Is(err, unix.ENODATA) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, syscall.ENOSYS)
}

func readXattr(get func([]byte) (int, error)) ([]byte, bool, error) {
	for range 3 {
		sz, err := get(nil)
		if isMissingXattrErr(err) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		if sz == 0 {
			return nil, false, nil
		}
		buf := make([]byte, sz)
		n, err := get(buf)
		if errors.Is(err, unix.ERANGE) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		return buf[:n], true, nil
	}
	return nil, false, unix.ERANGE
}

func copyXattr(get func([]byte) (int, error), set func([]byte) error, remove func() error) error {
	val, ok, err := readXattr(get)
	if err != nil {
		return err
	}
	if !ok {
		if rmErr := remove(); rmErr != nil && !isMissingXattrErr(rmErr) {
			return rmErr
		}
		return nil
	}
	return set(val)
}

func readFDXattr(fd int, attr string) ([]byte, bool, error) {
	return readXattr(func(dest []byte) (int, error) {
		return unix.Fgetxattr(fd, attr, dest)
	})
}

func copyFDXattr(srcFD, dstFD int, attr string) error {
	return copyXattr(
		func(dest []byte) (int, error) { return unix.Fgetxattr(srcFD, attr, dest) },
		func(data []byte) error { return unix.Fsetxattr(dstFD, attr, data, 0) },
		func() error { return unix.Fremovexattr(dstFD, attr) },
	)
}

func copyPathXattr(srcPath, dstPath, attr string) error {
	return copyXattr(
		func(dest []byte) (int, error) { return unix.Lgetxattr(srcPath, attr, dest) },
		func(data []byte) error { return unix.Lsetxattr(dstPath, attr, data, 0) },
		func() error { return unix.Lremovexattr(dstPath, attr) },
	)
}

func copySymlinkACLs(_ *os.Root, _ string, _ *os.Root, _ string) error {
	return nil
}

func copyFileACLs(srcFile, dstFile *os.File) error {
	if taskArchiveCrossMoveHook != nil {
		if err := taskArchiveCrossMoveHook("copy-file-acl", "", srcFile.Name(), dstFile.Name()); err != nil {
			return err
		}
	}
	return copyFDXattr(int(srcFile.Fd()), int(dstFile.Fd()), posixACLAccessXattr)
}

func copyDirACLs(srcRoot *os.Root, dstDir *os.File) error {
	if taskArchiveCrossMoveHook != nil {
		if err := taskArchiveCrossMoveHook("copy-dir-acl", "", srcRoot.Name(), dstDir.Name()); err != nil {
			return err
		}
	}
	srcDir, err := srcRoot.Open(".")
	if err != nil {
		return err
	}
	defer srcDir.Close()
	if err := copyFDXattr(int(srcDir.Fd()), int(dstDir.Fd()), posixACLAccessXattr); err != nil {
		return err
	}
	return copyFDXattr(int(srcDir.Fd()), int(dstDir.Fd()), posixACLDefaultXattr)
}
