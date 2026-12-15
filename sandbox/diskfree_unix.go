//go:build unix

package sandbox

import "golang.org/x/sys/unix"

// diskFree returns the bytes available to an unprivileged writer on the
// filesystem holding path. Bavail (not Bfree) is the number the kernel would
// still let us write, so it is the honest answer for "does the audit log have
// room". A failure returns ok=false and the caller treats it as unknown space
// rather than as a failure: not being able to ask is not the same as being full.
func diskFree(path string) (uint64, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(path, &st); err != nil {
		return 0, false
	}
	// Different platforms type these fields differently (int64 on Linux, uint64
	// on Darwin); convert through uint64 explicitly.
	return uint64(st.Bavail) * uint64(st.Bsize), true
}
