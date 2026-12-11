package sandbox

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

func TestWorkspaceTargetReason(t *testing.T) {
	taskDir := t.TempDir()
	mk := func(rel string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(taskDir, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, rel string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(taskDir, rel)); err != nil {
			t.Fatal(err)
		}
	}
	mk("dir/sub")
	mk("real")
	if err := os.WriteFile(filepath.Join(taskDir, "file"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	link("/usr/local/bin", "leaf-link")
	link("real", "dir-link")
	link("/nonexistent", "dangling")
	link("file", "file-link")
	if err := syscall.Mkfifo(filepath.Join(taskDir, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}

	for _, ok := range []string{
		"/workspace/new",          // nothing there yet
		"/workspace/new/deep/er",  // nothing there yet, several levels
		"/workspace/dir",          // a real directory
		"/workspace/dir/sub",      // real directories all the way
		"/workspace/dir/sub/new",  // real directories, then nothing
		"/workspace/file",         // a regular file (a file bind lands on a file)
		"/workspace/dir/../real",  // cleaned by the caller; cleaned here too
		"/workspace/real/",        // trailing separator
		"/workspace/dir/sub/new/", // trailing separator on a missing leaf
	} {
		if reason := workspaceTargetReason(taskDir, filepath.Clean(ok)); reason != "" {
			t.Errorf("%s refused: %s", ok, reason)
		}
	}
	for target, want := range map[string]string{
		"/workspace/leaf-link":                 "/workspace/leaf-link is a symlink",
		"/workspace/dir-link":                  "/workspace/dir-link is a symlink",
		"/workspace/dir-link/kb":               "/workspace/dir-link is a symlink",
		"/workspace/dangling":                  "/workspace/dangling is a symlink",
		"/workspace/dangling/a/b":              "/workspace/dangling is a symlink",
		"/workspace/file-link":                 "/workspace/file-link is a symlink",
		"/workspace/file/kb":                   "/workspace/file is not a directory",
		"/workspace/pipe":                      "/workspace/pipe is neither a directory nor a regular file",
		"/workspace/pipe/kb":                   "/workspace/pipe is not a directory",
		"/workspace":                           "not strictly under /workspace",
		"/workspace/..":                        "not strictly under /workspace",
		"/usr/local/bin":                       "not strictly under /workspace",
		"/workspace-other/kb":                  "not strictly under /workspace",
		"/workspace/dir/../../etc":             "not strictly under /workspace",
		"/workspace/dir/sub/../../leaf-link/x": "/workspace/leaf-link is a symlink",
	} {
		if reason := workspaceTargetReason(taskDir, filepath.Clean(target)); !strings.Contains(reason, want) {
			t.Errorf("%s: reason %q, want one containing %q", target, reason, want)
		}
	}

	// A component that cannot be examined is refused, not assumed absent.
	if os.Geteuid() != 0 {
		mk("locked/inner")
		if err := os.Chmod(filepath.Join(taskDir, "locked"), 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(taskDir, "locked"), 0o755) })
		if reason := workspaceTargetReason(taskDir, "/workspace/locked/inner"); !strings.Contains(reason, "cannot be examined") {
			t.Errorf("unreadable parent: reason %q, want one saying it cannot be examined", reason)
		}
	}
}

// dropLinkedTargets keeps the order and the other entries of the list.
func TestDropLinkedTargetsKeepsTheRest(t *testing.T) {
	taskDir := t.TempDir()
	if err := os.Symlink("/usr/local/bin", filepath.Join(taskDir, "tools")); err != nil {
		t.Fatal(err)
	}
	specs := []string{"/srv/kb/a:/workspace/a:ro", "/srv/kb/tools:/workspace/tools:ro", "/srv/kb/b:/workspace/deep/b:ro"}
	want := []string{"/srv/kb/a:/workspace/a:ro", "/srv/kb/b:/workspace/deep/b:ro"}
	if got := dropLinkedTargets(specs, taskDir); !reflect.DeepEqual(got, want) {
		t.Fatalf("dropLinkedTargets = %#v, want %#v", got, want)
	}
	if got := dropLinkedTargets(nil, taskDir); got != nil {
		t.Fatalf("dropLinkedTargets(nil) = %#v", got)
	}
}
