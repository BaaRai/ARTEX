//go:build unix && !linux

package server

import (
	"fmt"
	"io/fs"
	"os"
	"runtime"
)

func errCrossMoveACLsUnsupported() error {
	return fmt.Errorf("cross-mount archive move cannot preserve native ACLs on %s", runtime.GOOS)
}

func copySpecialRootEntry(_ *os.Root, _ string, _ *os.Root, _, _ string, _ fs.FileMode, _ archiveEntryMeta) error {
	return errCrossMoveACLsUnsupported()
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
