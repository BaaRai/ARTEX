//go:build !unix

package server

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"time"
)

type archiveEntryMeta struct {
	mtime time.Time
}

func lstatEntryMeta(_ *os.Root, _ string, info fs.FileInfo) (archiveEntryMeta, error) {
	return archiveEntryMeta{mtime: info.ModTime()}, nil
}

func (archiveEntryMeta) fileID() (archiveFileID, bool) {
	return archiveFileID{}, false
}

func (archiveEntryMeta) hardLinkKey() (archiveFileID, bool) {
	return archiveFileID{}, false
}

func chownFile(_ *os.File, _ archiveEntryMeta) error { return nil }

func chownRootEntry(_ *os.Root, _ string, _ archiveEntryMeta) error { return nil }

func setRootEntryTimes(root *os.Root, name string, meta archiveEntryMeta) error {
	if fi, err := root.Lstat(name); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	return root.Chtimes(name, meta.mtime, meta.mtime)
}

func syncRootDir(_ *os.Root) error { return nil }

func copySpecialRootEntry(_ *os.Root, _ string, _ *os.Root, _, _ string, mode fs.FileMode, _ archiveEntryMeta) error {
	return fmt.Errorf("unsupported special file mode %s", mode)
}

func errCrossMoveACLsUnsupported() error {
	return fmt.Errorf("cross-mount archive move cannot preserve native ACLs on %s", runtime.GOOS)
}

func copySymlinkACLs(_ *os.Root, _ string, _ *os.Root, _ string) error {
	return errCrossMoveACLsUnsupported()
}

func copyFileACLs(_, _ *os.File) error {
	return errCrossMoveACLsUnsupported()
}

func copyDirACLs(_ *os.Root, _ *os.File) error {
	return errCrossMoveACLsUnsupported()
}
