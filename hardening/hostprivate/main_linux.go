// Command hostprivate manages one optional, root-only directory on a Linux host.
// It never imports files or starts a worker.
package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

const (
	directory = "var/lib/host-private"
	ruleName  = "host-private.conf"
	config    = "etc/tmpfiles.d/" + ruleName
	// Keep the exact bytes of the original standalone host_private.py rule.
	rule = "# Managed by host_private.py\nd /var/lib/host-private 0700 0 0 -\n"
)

type store struct {
	root     string
	uid, gid uint32
}

func (s store) path(name string) string { return filepath.Join(s.root, name) }

func (s store) parents() error {
	for _, dir := range []string{".", "run", "etc", "etc/tmpfiles.d", "var", "var/lib"} {
		var st unix.Stat_t
		if err := unix.Lstat(s.path(dir), &st); err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid != s.uid || st.Mode&0022 != 0 {
			return errors.New("untrusted parent directory")
		}
	}
	return nil
}

func (s store) matches(st *unix.Stat_t, mode uint32) bool {
	return st.Mode == mode && st.Uid == s.uid && st.Gid == s.gid &&
		(mode&unix.S_IFMT != unix.S_IFREG || st.Nlink == 1)
}

// Also check before removal: deleting the local file can expose a lower
// priority rule installed since the original setup.
func (s store) conflicts() error {
	for _, dir := range []string{"run", "usr/lib", "usr/local/lib"} {
		if _, err := os.Lstat(s.path(dir + "/tmpfiles.d/" + ruleName)); !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot rule out a conflicting tmpfiles entry")
		}
	}
	return nil
}

func (s store) check() error {
	var st unix.Stat_t
	if err := unix.Lstat(s.path(directory), &st); err != nil {
		return err
	}
	if !s.matches(&st, unix.S_IFDIR|0700) {
		return errors.New("private directory metadata mismatch")
	}
	if err := unix.Lstat(s.path(config), &st); err != nil {
		return err
	}
	if !s.matches(&st, unix.S_IFREG|0644) || st.Size != int64(len(rule)) {
		return errors.New("unexpected tmpfiles rule")
	}
	data, err := os.ReadFile(s.path(config))
	if err != nil {
		return err
	}
	if string(data) != rule {
		return errors.New("unrecognized tmpfiles rule")
	}
	return s.conflicts()
}

// Probe as the actual unprivileged reader. The trailing /. forces a new
// directory search without opening or enumerating any files in it.
func (s store) probe() error {
	if err := s.parents(); err != nil {
		return err
	}
	if err := s.check(); err != nil {
		return err
	}
	if _, err := os.Stat(s.path(directory) + "/."); !errors.Is(err, unix.EACCES) {
		return errors.New("directory search denial not confirmed")
	}
	return s.check()
}

func (s store) manage(action string, apply func(*os.File) error) error {
	if err := s.parents(); err != nil {
		return err
	}
	// Leave the lock inode in place across removals. A new inode could
	// otherwise allow two administrators to hold different locks.
	lock, err := os.OpenFile(s.path("run/host-private.lock"), os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_NOCTTY, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(lock.Fd()), &st); err != nil {
		return err
	}
	if !s.matches(&st, unix.S_IFREG|0600) {
		return errors.New("unexpected lock metadata")
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return errors.New("another operation is in progress")
		}
		return err
	}
	switch action {
	case "check":
		return s.check()
	case "install":
		return s.install(lock, apply)
	case "remove":
		if err := s.check(); err != nil {
			return err
		}
		// rmdir refuses non-empty directories. Keep the rule if it fails.
		if err := unix.Rmdir(s.path(directory)); err != nil {
			return err
		}
		return unix.Unlink(s.path(config))
	default:
		return errors.New("unknown operation")
	}
}

func (s store) publish() error {
	file, err := os.CreateTemp(s.path("etc/tmpfiles.d"), ".host-private-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.WriteString(rule); err == nil {
		err = file.Chown(int(s.uid), int(s.gid))
	}
	if err == nil {
		err = file.Chmod(0644)
	}
	if closeErr := file.Close(); err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	// No overwrite, including a dangling symlink.
	return os.Link(file.Name(), s.path(config))
}

func (s store) install(lock *os.File, apply func(*os.File) error) error {
	for _, path := range []string{directory, config} {
		if _, err := os.Lstat(s.path(path)); !errors.Is(err, os.ErrNotExist) {
			return s.check()
		}
	}
	if err := s.conflicts(); err != nil {
		return err
	}
	dir := s.path(directory)
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	err := os.Chown(dir, int(s.uid), int(s.gid))
	if err == nil {
		err = os.Chmod(dir, 0700)
	}
	if err == nil {
		err = s.publish()
	}
	if err != nil {
		return errors.Join(err, unix.Rmdir(dir))
	}
	if err = apply(lock); err == nil {
		err = s.check()
	}
	if err == nil {
		return nil
	}
	// Never remove an unfamiliar rule, or discard files placed in the
	// directory while the initial policy was being applied.
	if checkErr := s.check(); checkErr != nil {
		return errors.Join(err, checkErr)
	}
	if rmErr := unix.Rmdir(dir); rmErr != nil {
		return errors.Join(err, rmErr)
	}
	return errors.Join(err, unix.Unlink(s.path(config)))
}

func (s store) run(action string) error {
	if action == "probe" {
		if os.Geteuid() == 0 {
			return errors.New("probe requires an unprivileged reader")
		}
		return s.probe()
	}
	if os.Geteuid() != 0 {
		return errors.New("administration requires root")
	}
	return s.manage(action, func(lock *os.File) error {
		cmd := exec.Command("/usr/bin/systemd-tmpfiles", "--root="+s.root, "--create", ruleName)
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.ExtraFiles = []*os.File{lock}
		return cmd.Run()
	})
}

func main() {
	const usage = "usage: hostprivate install|check|probe|remove"
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	action := os.Args[1]
	switch action {
	case "install", "check", "probe", "remove":
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	start := time.Now().UTC()
	err := (store{root: "/"}).run(action)
	fmt.Printf("action=%s start=%s end=%s expected_rule_sha256=%x ok=%t\n",
		action, start.Format(time.RFC3339Nano), time.Now().UTC().Format(time.RFC3339Nano), sha256.Sum256([]byte(rule)), err == nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
