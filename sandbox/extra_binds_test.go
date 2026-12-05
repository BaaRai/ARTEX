package sandbox

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestWorkerExtraBinds(t *testing.T) {
	cases := []struct {
		name string
		env  string
		want []string
	}{
		{"empty unset", "", nil},
		{"whitespace only", "   ", nil},

		// Mode defaults to ro; an explicit mode is preserved.
		{"two-field defaults to ro", "/srv/kb:/app/kb", []string{"/srv/kb:/app/kb:ro"}},
		{"explicit ro", "/srv/kb:/app/kb:ro", []string{"/srv/kb:/app/kb:ro"}},
		{"explicit rw", "/srv/data:/app/data:rw", []string{"/srv/data:/app/data:rw"}},
		{"two entries", "/a/b:/x,/c/d:/y:rw", []string{"/a/b:/x:ro", "/c/d:/y:rw"}},
		{"trailing comma", "/a:/b,", []string{"/a:/b:ro"}},
		{"inner whitespace trimmed", "  /a:/b , /c:/d:rw ", []string{"/a:/b:ro", "/c:/d:rw"}},

		// Paths are cleaned before mounting, so the spec that is mounted is the
		// one that was validated.
		{"trailing slashes cleaned", "/srv/kb/:/app/kb/", []string{"/srv/kb:/app/kb:ro"}},
		{"dot segments cleaned", "/srv/./kb:/app//kb", []string{"/srv/kb:/app/kb:ro"}},
		{"parent segments cleaned", "/srv/x/../kb:/app/kb", []string{"/srv/kb:/app/kb:ro"}},

		// The bypasses that sank the first version: a reserved container path
		// spelled with a trailing slash or a .. segment.
		{"reserved /workspace via trailing slash", "/host:/workspace/", nil},
		{"reserved /tmp via dot-dot", "/host:/tmp/../tmp", nil},
		{"container .. to root", "/host:/workspace/..", nil},

		// The Docker socket and the device / kernel trees.
		{"docker.sock var-run", "/var/run/docker.sock:/x", nil},
		{"docker.sock run", "/run/docker.sock:/x", nil},
		{"docker.sock renamed target still refused by name", "/opt/docker.sock:/x", nil},
		{"dev node", "/dev/sda:/x", nil},
		{"proc", "/proc/1/mem:/x", nil},
		{"sys", "/sys/kernel/security:/x", nil},
		{"run root itself", "/run:/x", nil},
		{"docker data root", "/var/lib/docker/volumes:/x", nil},

		// Ancestors of a refused root: mounting these would expose the root as a
		// subdirectory on the host (the bypass that reaches /var/lib/docker).
		{"ancestor /var", "/var:/x", nil},
		{"ancestor /var/lib", "/var/lib:/x", nil},
		{"docker.sock stays refused with explicit ro", "/var/run/docker.sock:/x:ro", nil},
		{"docker.sock stays refused with explicit rw", "/var/run/docker.sock:/x:rw", nil},
		{"socket by name at a clean path", "/opt/app.sock:/x", nil},
		// A child of /var/lib that does not overlap a refused root is still allowed,
		// so the ancestor rule rejects only /var and /var/lib themselves. The path is
		// nonexistent on purpose, so the accept is decided by the path gate, not by a
		// host-dependent Lstat of a real directory.
		{"var child not an ancestor accepted", "/var/lib/artex-nonexistent-kb:/app/kb",
			[]string{"/var/lib/artex-nonexistent-kb:/app/kb:ro"}},
		// A host path invisible to the runner is accepted on the path gate alone,
		// never dropped for being invisible (#702).
		{"invisible host path accepted ro", "/definitely/not/here:/app/x", []string{"/definitely/not/here:/app/x:ro"}},

		// Plain syntax errors.
		{"relative host rejected", "rel:/app", nil},
		{"relative container rejected", "/host:rel", nil},
		{"root host rejected", "/:/app", nil},
		{"root container rejected", "/host:/", nil},
		{"reserved /workspace rejected", "/host:/workspace", nil},
		{"reserved /home/exec rejected", "/host:/home/exec", nil},
		{"unknown mode rejected", "/a:/b:badmode", nil},
		{"empty mode rejected", "/a:/b:", nil},
		{"too many fields rejected", "/a:/b:ro:extra", nil},
		{"one-field rejected", "/a", nil},

		{"mix keeps the valid entries", "/a:/b,bogus,/var/run/docker.sock:/d,/c:/d:rw",
			[]string{"/a:/b:ro", "/c:/d:rw"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvWorkerExtraBinds, tc.env)
			got := workerExtraBinds()
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("%s=%q: got %#v, want %#v", EnvWorkerExtraBinds, tc.env, got, tc.want)
			}
		})
	}
}

func TestNormalizeExtraBind(t *testing.T) {
	cases := []struct {
		entry    string
		wantSpec string // "" means the entry must be rejected
	}{
		{"/a:/b", "/a:/b:ro"},
		{"/a:/b:rw", "/a:/b:rw"},
		{"/srv/kb/:/app/kb/", "/srv/kb:/app/kb:ro"},
		{"", ""},
		{"/a", ""},
		{"/a:/b:ro:extra", ""},
		{"rel:/b", ""},
		{"/a:rel", ""},
		{"/:/b", ""},
		{"/a:/", ""},
		{"/a:/workspace", ""},
		{"/a:/workspace/", ""},
		{"/a:/b:x", ""},
		{"/var/run/docker.sock:/b", ""},
		{"/dev/sda:/b", ""},
		{"/var:/b", ""},
		{"/var/lib:/b", ""},
		{"/opt/app.sock:/b", ""},
		{"/srv/data.socket:/b", "/srv/data.socket:/b:ro"},
	}
	for _, tc := range cases {
		spec, reason := normalizeExtraBind(tc.entry)
		if tc.wantSpec == "" {
			if reason == "" {
				t.Errorf("%q: want rejected, got spec %q with no reason", tc.entry, spec)
			}
			if spec != "" {
				t.Errorf("%q: rejected entry returned non-empty spec %q", tc.entry, spec)
			}
			continue
		}
		if reason != "" {
			t.Errorf("%q: want spec %q, got rejected: %s", tc.entry, tc.wantSpec, reason)
		}
		if spec != tc.wantSpec {
			t.Errorf("%q: got spec %q, want %q", tc.entry, spec, tc.wantSpec)
		}
	}
}

func TestDangerousHostReason(t *testing.T) {
	refused := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/opt/docker.sock",
		"/opt/app.sock",
		"/proc",
		"/proc/1/mem",
		"/sys",
		"/sys/kernel",
		"/dev",
		"/dev/sda",
		"/run",
		"/run/foo",
		"/var/run",
		"/var/run/foo",
		"/var/lib/docker",
		"/var/lib/docker/volumes",
		// Ancestors of a refused root must also be refused.
		"/var",
		"/var/lib",
	}
	for _, p := range refused {
		if dangerousHostReason(p) == "" {
			t.Errorf("%q: want refused, got allowed", p)
		}
	}
	// These resemble the refused roots but do not overlap them: the guard must let
	// them through (no over-matching on substrings or siblings).
	allowed := []string{
		"/srv/kb",
		"/home/host/kb",
		"/opt/data",
		"/devices",
		"/system",
		"/variant",
		"/var/log",
		"/var/lib/docker-helper",
		"/srv/data.socket",
	}
	for _, p := range allowed {
		if r := dangerousHostReason(p); r != "" {
			t.Errorf("%q: want allowed, got refused: %s", p, r)
		}
	}
}

func TestUnsafeFileModeReason(t *testing.T) {
	unsafe := []os.FileMode{
		os.ModeSymlink,
		os.ModeSocket,
		os.ModeDevice,
		os.ModeDevice | os.ModeCharDevice,
		os.ModeNamedPipe,
	}
	for _, m := range unsafe {
		if unsafeFileModeReason(m) == "" {
			t.Errorf("mode %v: want unsafe, got safe", m)
		}
	}
	// A regular file (0) and a directory are the only kinds allowed.
	safe := []os.FileMode{
		0,
		os.ModeDir,
		os.ModeDir | 0o755,
	}
	for _, m := range safe {
		if r := unsafeFileModeReason(m); r != "" {
			t.Errorf("mode %v: want safe, got unsafe: %s", m, r)
		}
	}
}

// skipIfUnderDangerousRoot keeps the filesystem-backed tests honest on hosts whose
// temp dir lives under one of the refused roots (e.g. TMPDIR in /run): there the
// path gate fires before the mode check, which is correct but not what we mean to
// exercise here.
func skipIfUnderDangerousRoot(t *testing.T, p string) {
	t.Helper()
	if dangerousHostReason(filepath.Clean(p)) != "" {
		t.Skipf("temp dir %q is under a refused root; skipping mode-check test", p)
	}
}

func TestWorkerExtraBindsRejectsRealSocket(t *testing.T) {
	dir := t.TempDir()
	skipIfUnderDangerousRoot(t, dir)
	// Deliberately not a *.sock name and not under a refused root, so the path gate
	// lets it through and only the Lstat mode check can reject it.
	sock := filepath.Join(dir, "app.unixsock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("cannot create unix socket: %v", err)
	}
	defer ln.Close()

	t.Setenv(EnvWorkerExtraBinds, sock+":/app/x")
	if got := workerExtraBinds(); got != nil {
		t.Fatalf("a real unix socket must be refused, got %#v", got)
	}
}

func TestWorkerExtraBindsRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	skipIfUnderDangerousRoot(t, dir)
	target := filepath.Join(dir, "real")
	if err := os.Mkdir(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}

	t.Setenv(EnvWorkerExtraBinds, link+":/app/x")
	if got := workerExtraBinds(); got != nil {
		t.Fatalf("a symlink host path must be refused, got %#v", got)
	}
}

func TestWorkerExtraBindsAllowsRealDir(t *testing.T) {
	dir := t.TempDir()
	skipIfUnderDangerousRoot(t, dir)
	kb := filepath.Join(dir, "kb")
	if err := os.Mkdir(kb, 0o755); err != nil {
		t.Fatal(err)
	}

	t.Setenv(EnvWorkerExtraBinds, kb+":/app/kb")
	want := []string{filepath.Clean(kb) + ":/app/kb:ro"}
	if got := workerExtraBinds(); !reflect.DeepEqual(got, want) {
		t.Fatalf("a real directory must be allowed read-only: got %#v, want %#v", got, want)
	}
	// Sanity: the accepted spec mounts exactly the cleaned path we validated.
	if !strings.HasPrefix(want[0], filepath.Clean(kb)+":") {
		t.Fatalf("normalized spec %q does not start with the cleaned host path", want[0])
	}
}
