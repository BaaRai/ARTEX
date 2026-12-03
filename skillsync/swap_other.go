//go:build !linux

package skillsync

func swapDirs(tmp, target, live, name string) error { return swapByRename(tmp, target, live, name) }
