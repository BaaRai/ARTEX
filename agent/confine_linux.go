//go:build linux

package agent

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock access rights (linux/landlock.h). ABI 1 is the base set; REFER and TRUNCATE came with
// ABI 2 and 3, and are handled only where the kernel knows them.
const (
	llExecute    = 1 << 0
	llWriteFile  = 1 << 1
	llReadFile   = 1 << 2
	llReadDir    = 1 << 3
	llRemoveDir  = 1 << 4
	llRemoveFile = 1 << 5
	llMakeChar   = 1 << 6
	llMakeDir    = 1 << 7
	llMakeReg    = 1 << 8
	llMakeSock   = 1 << 9
	llMakeFifo   = 1 << 10
	llMakeBlock  = 1 << 11
	llMakeSym    = 1 << 12
	llRefer      = 1 << 13
	llTruncate   = 1 << 14

	llRulePathBeneath = 1
	llAbi1Mask        = (1 << 13) - 1
)

// confineReadOnly are the system paths the helper may read and execute (ripgrep, the Go runtime's
// own reads). Nothing under them is writable.
var confineReadOnly = []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/dev", "/proc", "/sys"}

// ConfineToDir restricts the calling process, for good and in every thread, to reading and writing
// below dir, plus reading and executing the system paths. Landlock checks the final target of every
// access, so a symbolic link that a worker planted inside dir and that points outside it is refused
// when it is followed, with no window between a check and the use. It fails when the kernel offers no
// Landlock: the caller decides whether to go on without it.
func ConfineToDir(dir string) error {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, 1) // LANDLOCK_CREATE_RULESET_VERSION
	if errno != 0 {
		return fmt.Errorf("the kernel offers no Landlock (%v)", errno)
	}
	handled := uint64(llAbi1Mask)
	if abi >= 2 {
		handled |= llRefer
	}
	if abi >= 3 {
		handled |= llTruncate
	}
	attr := struct {
		handledAccessFS uint64
	}{handled}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("create the Landlock ruleset: %v", errno)
	}
	rs := int(fd)
	defer unix.Close(rs)

	addBeneath := func(path string, access uint64) error {
		pfd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		defer unix.Close(pfd)
		// struct landlock_path_beneath_attr is packed: u64 allowed_access, s32 parent_fd.
		var rule [12]byte
		*(*uint64)(unsafe.Pointer(&rule[0])) = access & handled
		*(*int32)(unsafe.Pointer(&rule[8])) = int32(pfd)
		if _, _, e := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rs), llRulePathBeneath, uintptr(unsafe.Pointer(&rule[0])), 0, 0, 0); e != 0 {
			return e
		}
		return nil
	}
	all := uint64(handled)
	if err := addBeneath(dir, all); err != nil {
		return fmt.Errorf("allow %s: %w", dir, err)
	}
	for _, p := range confineReadOnly {
		if err := addBeneath(p, llExecute|llReadFile|llReadDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("allow %s: %w", p, err)
		}
	}
	// no_new_privs is required, and a Landlock domain applies per thread: set both on every thread.
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %v", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rs), 0, 0); e != 0 {
		return fmt.Errorf("restrict the helper: %v", e)
	}
	return nil
}
