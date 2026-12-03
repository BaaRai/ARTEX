package skillsync

import (
	"os"
	"path/filepath"
)

// swapByRename moves the old copy aside, then the new one in. Between the two renames the skill is
// missing from its place; the old copy sits in .artex-sync/old-<name>-* in the live directory, and the next
// run (cleanStale) puts it back. Used where an atomic exchange is not available.
func swapByRename(tmp, target, live, name string) error {
	work, err := ensureRealDir(filepath.Join(live, workDirName))
	if err != nil {
		return err
	}
	old, err := os.MkdirTemp(work, oldPrefix+name+"-")
	if err != nil {
		return err
	}
	if err := os.Remove(old); err != nil {
		return err
	}
	if err := os.Rename(target, old); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Rename(old, target)
		return err
	}
	// Leave the old version where the caller expects it: in tmp.
	return os.Rename(old, filepath.Clean(tmp))
}
