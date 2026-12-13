package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func fixture(t *testing.T) store {
	t.Helper()
	s := store{t.TempDir(), uint32(os.Geteuid()), uint32(os.Getegid())}
	for _, path := range []string{"run", "var/lib", "etc/tmpfiles.d"} {
		must(t, os.MkdirAll(s.path(path), 0755))
	}
	return s
}

func noApply(*os.File) error { return nil }

func TestLifecycle(t *testing.T) {
	s := fixture(t)
	calls := 0
	apply := func(*os.File) error { calls++; return nil }
	for _, op := range []string{"install", "check", "install"} {
		must(t, s.manage(op, apply))
	}
	dir, conf := s.path("var/lib/host-private"), s.path("etc/tmpfiles.d/host-private.conf")
	data, err := os.ReadFile(conf)
	must(t, err)
	if calls != 1 || string(data) != "# Managed by host_private.py\nd /var/lib/host-private 0700 0 0 -\n" {
		t.Fatalf("rule applied %d times or wrong contents", calls)
	}
	for path, mode := range map[string]os.FileMode{dir: os.ModeDir | 0700, conf: 0644} {
		st, err := os.Lstat(path)
		must(t, err)
		if st.Mode() != mode {
			t.Fatalf("unexpected mode %v", st.Mode())
		}
	}
	sample := filepath.Join(dir, "sample")
	must(t, os.WriteFile(sample, []byte("keep"), 0600))
	if err := s.manage("remove", nil); !errors.Is(err, unix.ENOTEMPTY) {
		t.Fatalf("non-empty removal: %v", err)
	}
	must(t, s.manage("check", nil))
	b, err := os.ReadFile(sample)
	must(t, err)
	if string(b) != "keep" {
		t.Fatal("changed private file")
	}
	must(t, os.Remove(sample))
	must(t, s.manage("remove", nil))
	for _, name := range []string{dir, conf} {
		if _, err := os.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("remaining object: %v", err)
		}
	}
}

func TestPartialOrChangedInstall(t *testing.T) {
	for _, damage := range []string{"directory missing", "rule missing", "different bytes", "group writable", "extra link", "directory symlink", "fifo", "wrong mode"} {
		t.Run(damage, func(t *testing.T) {
			s := fixture(t)
			must(t, s.manage("install", noApply))
			dir, conf := s.path(directory), s.path(config)
			switch damage {
			case "directory missing":
				must(t, os.Remove(dir))
			case "rule missing":
				must(t, os.Remove(conf))
			case "different bytes":
				must(t, os.WriteFile(conf, []byte("# Managed by host_private.py\nd /var/lib/host-private 0755 0 0 -\n"), 0644))
			case "group writable":
				must(t, os.Chmod(s.path("var"), 0775))
			case "extra link":
				must(t, os.Link(conf, s.path("copy")))
			case "directory symlink":
				must(t, os.Rename(dir, dir+".old"))
				must(t, os.Symlink(dir+".old", dir))
			case "fifo":
				must(t, os.Remove(conf))
				must(t, unix.Mkfifo(conf, 0644))
			case "wrong mode":
				must(t, os.Chmod(dir, 0755))
			}
			for _, op := range []string{"check", "install", "remove"} {
				if s.manage(op, noApply) == nil {
					t.Fatalf("%s accepted drift", op)
				}
			}
			for path, missing := range map[string]bool{dir: damage == "directory missing", conf: damage == "rule missing"} {
				if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) != missing {
					t.Fatal("state changed")
				}
			}
		})
	}
}

func TestConflictBeforeInstall(t *testing.T) {
	for _, name := range []string{"etc/tmpfiles.d/host-private.conf", "run/tmpfiles.d/host-private.conf", "usr/lib/tmpfiles.d/host-private.conf", "usr/local/lib/tmpfiles.d/host-private.conf", "run/host-private.lock"} {
		t.Run(name, func(t *testing.T) {
			s := fixture(t)
			path := s.path(name)
			must(t, os.MkdirAll(filepath.Dir(path), 0755))
			must(t, os.Symlink("absent", path))
			if s.manage("install", noApply) == nil {
				t.Fatal("accepted dangling link")
			}
			if target, err := os.Readlink(path); err != nil || target != "absent" {
				t.Fatal("replaced link")
			}
			if _, err := os.Stat(s.path(directory)); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("unexpected directory")
			}
		})
	}
}

func TestConflictingRuleAfterInstall(t *testing.T) {
	s := fixture(t)
	must(t, s.manage("install", noApply))
	other := s.path("usr/lib/tmpfiles.d/host-private.conf")
	must(t, os.MkdirAll(filepath.Dir(other), 0755))
	must(t, os.WriteFile(other, []byte("foreign entry"), 0644))
	for _, action := range []string{"check", "install", "remove"} {
		if s.manage(action, noApply) == nil {
			t.Errorf("%s accepted conflicting rules", action)
		}
	}
	must(t, os.Remove(other))
	must(t, s.manage("check", nil))
}

func TestConcurrentOperationsAreBusy(t *testing.T) {
	s := fixture(t)
	must(t, s.manage("install", func(lock *os.File) error {
		for _, op := range []string{"check", "install", "remove"} {
			if err := s.manage(op, noApply); err == nil || err.Error() != "another operation is in progress" {
				t.Fatalf("%s: %v", op, err)
			}
		}
		return nil
	}))
	must(t, s.manage("check", nil))
}

func TestRollbackDoesNotDiscardData(t *testing.T) {
	failed := errors.New("test failure")
	for _, name := range []string{"empty", "data", "changed rule"} {
		t.Run(name, func(t *testing.T) {
			s := fixture(t)
			sample := s.path("var/lib/host-private/keep")
			err := s.manage("install", func(*os.File) error {
				switch name {
				case "data":
					must(t, os.WriteFile(sample, []byte("preserve"), 0600))
				case "changed rule":
					must(t, os.WriteFile(s.path(config), []byte("changed"), 0644))
				}
				return failed
			})
			if !errors.Is(err, failed) {
				t.Fatalf("unexpected error: %v", err)
			}
			switch name {
			case "empty":
				for _, path := range []string{directory, config} {
					if _, err := os.Lstat(s.path(path)); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("rollback incomplete")
					}
				}
			case "data":
				must(t, s.manage("check", nil))
				if b, err := os.ReadFile(sample); err != nil || string(b) != "preserve" {
					t.Fatal("lost private data")
				}
			case "changed rule":
				if b, err := os.ReadFile(s.path(config)); err != nil || string(b) != "changed" {
					t.Fatal("removed foreign rule")
				}
			}
		})
	}
}

func TestProbeRejectsAccessibleDirectory(t *testing.T) {
	s := fixture(t)
	must(t, s.manage("install", noApply))
	if s.probe() == nil {
		t.Fatal("directory owner passed as an unprivileged reader")
	}
}
