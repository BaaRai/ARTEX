//go:build linux

package agent

import (
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

const fileIdentitySupported = true

// runWithFileIdentity runs fn on a thread of its own whose file system uid, file
// system gid and supplementary groups are those of id. On Linux these ids belong to
// the thread: setfsuid, setfsgid and the raw setgroups of x/sys/unix change the
// calling thread only (the syscall package's Setgroups changes every thread and is
// not used). The thread is locked to its goroutine and never unlocked, so the Go
// runtime ends it when the goroutine returns, on a panic or runtime.Goexit in fn
// too (the process's main thread is parked for good instead): no other goroutine
// ever runs with the changed ids, and nothing has to be restored. While it is
// locked the runtime never clones a new thread from it (the template thread does
// that), so no thread inherits the ids. Changing fsuid from 0 clears the
// thread's effective/permitted capabilities in the kernel, but changing
// between two non-zero uids (the container panel runs as 10000, the file
// tools as the executor 10001) does not — so enterFileIdentity drops the
// capability sets explicitly, or CAP_DAC_OVERRIDE from the panel binary's
// file capabilities would let fn read the panel's keys anyway. A panic in fn
// is raised again in the caller.
//
// The ids cover fn's own goroutine only: a goroutine fn starts runs on another
// thread with the server's ids, and a program fn would start gets its file system
// ids reset to root's by execve. fn must open everything itself, and start nothing.
// The scope is tested in filetools_identity_scope_root_linux_test.go.
func runWithFileIdentity(id FileToolIdentity, fn func()) error {
	done := make(chan error, 1)
	var panicked any
	go func() {
		runtime.LockOSThread()
		if err := enterFileIdentity(id); err != nil {
			done <- err
			return
		}
		defer func() {
			panicked = recover()
			done <- nil
		}()
		fn()
	}()
	err := <-done
	if panicked != nil {
		panic(panicked)
	}
	return err
}

// enterFileIdentity sets the ids of the calling thread and reads them back.
// setfsuid and setfsgid report no error: each returns the previous id, and an
// invalid id (-1) changes nothing and returns the current one.
func enterFileIdentity(id FileToolIdentity) error {
	uid, gid := int(id.UID), int(id.GID)
	if err := unix.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("file tool identity: setgroups: %w", err)
	}
	_, _ = unix.SetfsgidRetGid(gid)
	_, _ = unix.SetfsuidRetUid(uid)
	curGID, _ := unix.SetfsgidRetGid(-1)
	curUID, _ := unix.SetfsuidRetUid(-1)
	groups, err := unix.Getgroups()
	if err != nil || curUID != uid || curGID != gid || len(groups) != 1 || groups[0] != gid {
		return fmt.Errorf("file tool identity %d:%d did not take effect (fsuid %d, fsgid %d, groups %v)", uid, gid, curUID, curGID, groups)
	}
	// Drop every capability on this thread (see the func comment): with a
	// non-root panel the fsuid change alone leaves the effective set —
	// granted by the binary's file capabilities — intact.
	if err := dropThreadCaps(); err != nil {
		return fmt.Errorf("file tool identity: drop capabilities: %w", err)
	}
	return nil
}

// dropThreadCaps clears the calling thread's effective, permitted and
// inheritable capability sets. The thread is locked to its goroutine and
// discarded after fn, so nothing needs them restored.
func dropThreadCaps() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3, Pid: 0}
	var data [2]unix.CapUserData // all zero: no effective/permitted/inheritable caps
	_, _, errno := unix.Syscall(unix.SYS_CAPSET, uintptr(unsafe.Pointer(&hdr)), uintptr(unsafe.Pointer(&data[0])), 0)
	if errno != 0 {
		return errno
	}
	return nil
}
