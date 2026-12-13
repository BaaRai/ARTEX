//go:build linux

// This package tests Linux file permissions in a disposable process tree.
package landlock_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const marker = "verified file policy after parent exit"

func TestReadIsolation(t *testing.T) {
	if os.Getenv("ARTEX_LANDLOCK_TEST") != "1" {
		t.Skip("set ARTEX_LANDLOCK_TEST=1 and CGO_ENABLED=0 to check local Landlock support")
	}

	// Every role runs this test binary and uses the same temporary directory.
	switch os.Getenv("LANDLOCK_TEST_ROLE") {
	case "restricted":
		runRestricted(t)
		return
	case "descendant":
		if sid, err := unix.Getsid(0); err != nil || sid != os.Getpid() {
			t.Fatalf("not a session leader: sid %d, %v", sid, err)
		}
		// Do not test until the original test process has adopted us.
		deadline := time.Now().Add(5 * time.Second)
		for strconv.Itoa(os.Getppid()) != os.Getenv("LANDLOCK_TEST_OWNER") {
			if time.Now().After(deadline) {
				t.Fatal("parent did not exit")
			}
			time.Sleep(time.Millisecond)
		}
		checkAccess(t)
		t.Log(marker)
		return
	}

	dir := t.TempDir()
	for name, data := range map[string]string{"visible": "sample", "other": "private"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("other", filepath.Join(dir, "alias")); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"visible": "sample", "other": "private", "alias": "private"} {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != want {
			t.Fatalf("baseline %s = %q, %v", name, b, err)
		}
	}
	// A separate inode with identical, known contents isolates the execute
	// decision. Run only our static test binary, with no tests selected.
	cmd := fixture(t, "restricted", strconv.Itoa(os.Getpid()))
	binary, err := os.ReadFile(cmd.Path)
	if err != nil {
		t.Fatal(err)
	}
	attachment := filepath.Join(dir, "attachment")
	if err := os.WriteFile(attachment, binary, 0700); err != nil {
		t.Fatal(err)
	}
	if err := runCopy(attachment); err != nil {
		t.Fatalf("baseline execution (use an executable TMPDIR): %v", err)
	}
	if err := openForWrite(filepath.Join(dir, "visible")); err != nil {
		t.Fatalf("baseline write access: %v", err)
	}
	t.Log("before: sample reads, write open and execution of the copy allowed")
	// No other tests run in this package. Adopt and reap the sole descendant
	// even in a container without an init process.
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	defer unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 0, 0, 0, 0)
	cmd.Dir = dir
	cmd.WaitDelay = 10 * time.Second
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("restricted test: %v\n%s", err, out)
	}
	var status unix.WaitStatus
	for {
		_, err = unix.Wait4(-1, &status, 0, nil)
		if err != unix.EINTR {
			break
		}
	}
	if err != nil || !status.Exited() || status.ExitStatus() != 0 || !strings.Contains(string(out), marker) {
		t.Fatalf("descendant: wait %v, status %v\n%s", err, status, out)
	}
	t.Logf("descendant exit 0\n%s", out)
}

func fixture(t *testing.T, role, owner string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(exe, "-test.run=^TestReadIsolation$", "-test.v", "-test.timeout=15s")
	cmd.Env = []string{"ARTEX_LANDLOCK_TEST=1", "LANDLOCK_TEST_ROLE=" + role, "LANDLOCK_TEST_OWNER=" + owner}
	cmd.Stdin = os.Stdin
	return cmd
}

func runCopy(path string) error {
	cmd := exec.Command(path, "-test.list=^$")
	cmd.Env = []string{}
	// nil streams make os/exec open /dev/null. A denial there would
	// masquerade as a denial of the executable itself.
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

func openForWrite(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

func checkAccess(t *testing.T) {
	t.Helper()
	if b, err := os.ReadFile("visible"); err != nil || string(b) != "sample" {
		t.Fatalf("could not read the expected sample: %v", err)
	}
	for _, name := range []string{"other", "alias"} {
		if _, err := os.ReadFile(name); !errors.Is(err, unix.EACCES) {
			t.Fatalf("read %s: expected EACCES, got %v", name, err)
		}
	}
	if err := openForWrite("visible"); !errors.Is(err, unix.EACCES) {
		t.Fatalf("write open: expected EACCES, got %v", err)
	}
	f, err := os.Open("attachment")
	if err != nil {
		t.Fatalf("copy must stay readable: %v", err)
	}
	f.Close()
	var denied *os.PathError
	if err := runCopy("./attachment"); !errors.Is(err, unix.EACCES) ||
		!errors.As(err, &denied) || denied.Path != "./attachment" {
		t.Fatalf("execute copy: expected EACCES, got %v", err)
	}
}

func runRestricted(t *testing.T) {
	child := fixture(t, "descendant", os.Getenv("LANDLOCK_TEST_OWNER"))
	child.Stdout, child.Stderr = os.Stdout, os.Stderr
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	// Keep this one test goroutine on its own thread. Let Go retire the
	// restricted thread on return instead of returning it to the scheduler.
	runtime.LockOSThread()
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 || abi < 1 {
		t.Fatalf("Landlock unavailable: %v", errno)
	}
	t.Logf("Landlock ABI %d", abi)
	// These three independent rights are present in ABI 1. Opening for
	// writing does not test truncate, rename or removal.
	access := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE | unix.LANDLOCK_ACCESS_FS_WRITE_FILE | unix.LANDLOCK_ACCESS_FS_EXECUTE)
	rules, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&access)), unsafe.Sizeof(access), 0)
	if errno != 0 {
		t.Fatal(errno)
	}
	defer unix.Close(int(rules))
	// The new session starts a second copy of this static test binary.
	for _, path := range []string{"visible", "attachment", child.Path} {
		fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		allowed := uint64(unix.LANDLOCK_ACCESS_FS_READ_FILE)
		if path == child.Path {
			allowed |= unix.LANDLOCK_ACCESS_FS_EXECUTE
		}
		rule := unix.LandlockPathBeneathAttr{Allowed_access: allowed, Parent_fd: int32(fd)}
		_, _, errno = unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, rules, unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		unix.Close(fd)
		if errno != 0 {
			t.Fatal(errno)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	if _, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, rules, 0, 0); errno != 0 {
		t.Fatal(errno)
	}
	checkAccess(t)
	t.Log("after: sample readable, private reads, write open and copy execution denied")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	// The outer test waits for the descendant after this process exits.
}
