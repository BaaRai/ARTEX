//go:build unix

package traffic

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lqqyt2423/go-mitmproxy/cert"
)

// outsideCA creates a CA the way go-mitmproxy does in a directory outside the
// traffic tree, sets its key to 0644 and returns the key's path.
func outsideCA(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := cert.NewSelfSignCA(dir); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "mitmproxy-ca.pem")
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	return key
}

func wantKeyMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %o, want %o", path, got, want)
	}
}

// openRefuses checks that Open fails on dir and leaves the outside key at 0644.
func openRefuses(t *testing.T, dir, victim, what string) {
	t.Helper()
	tr, err := Open(dir, "127.0.0.1:0")
	if err == nil {
		tr.Close()
		t.Errorf("Open accepted %s", what)
	} else {
		t.Logf("refused: %v", err)
	}
	wantKeyMode(t, victim, 0o644)
}

// Open must not chmod a host file through a symlink in place of the CA key.
func TestOpenRefusesSymlinkedCAKey(t *testing.T) {
	victim := outsideCA(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Fatal(err)
	}
	openRefuses(t, dir, victim, "a symlinked CA key")
}

// Nor through a hard link, which shares the outside file's inode and mode.
func TestOpenRefusesHardlinkedCAKey(t *testing.T) {
	victim := outsideCA(t)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_ca"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(victim, filepath.Join(dir, "_ca", "mitmproxy-ca.pem")); err != nil {
		t.Skipf("hard link: %v", err)
	}
	openRefuses(t, dir, victim, "a hard-linked CA key")
}

// Nor through a symlinked _ca directory.
func TestOpenRefusesSymlinkedCADir(t *testing.T) {
	victim := outsideCA(t)
	dir := t.TempDir()
	if err := os.Symlink(filepath.Dir(victim), filepath.Join(dir, "_ca")); err != nil {
		t.Fatal(err)
	}
	openRefuses(t, dir, victim, "a symlinked _ca directory")
}
