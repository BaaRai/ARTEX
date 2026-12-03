package skillsync

import "golang.org/x/sys/unix"

// swapDirs exchanges tmp and target in one step (renameat2 RENAME_EXCHANGE): the skill is the old
// or the new copy at every moment. Afterwards tmp holds the old version. If the file system does not
// support the exchange, the rename pair is used.
func swapDirs(tmp, target, live, name string) error {
	err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, target, unix.RENAME_EXCHANGE)
	if err == nil {
		return nil
	}
	if err == unix.EINVAL || err == unix.ENOSYS || err == unix.EOPNOTSUPP {
		return swapByRename(tmp, target, live, name)
	}
	return err
}
