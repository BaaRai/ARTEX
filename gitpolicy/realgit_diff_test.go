package gitpolicy

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gitConfigGet reads one key from a config file the way git does.
func gitConfigGet(t *testing.T, git, file, key string) (string, bool) {
	t.Helper()
	cmd := exec.Command(git, "config", "--file", file, "--get", key)
	out, err := cmd.CombinedOutput()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return "", false
		}
		t.Fatalf("git config --get %s failed: %v\n%s", key, err, out)
	}
	return strings.TrimSpace(string(out)), true
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRealGitConfigListAgreesHostileKeysAreDropped(t *testing.T) {
	git := gitBin(t)
	cases := []struct {
		name, body, key, want string
	}{
		{"fsmonitor", "[core]\n\tfsmonitor = /tmp/fs\n", "core.fsmonitor", "/tmp/fs"},
		{"bom", "\ufeff[core]\n\tfsmonitor = /tmp/fs\n", "core.fsmonitor", "/tmp/fs"},
		{"dotted remote ext", "[remote.origin]\n\turl = ext::/bin/sh -c id\n", "remote.origin.url", "ext::/bin/sh -c id"},
		{"tab subsection", "[filter\t\"x\"]\n\tsmudge = /tmp/s\n", "filter.x.smudge", "/tmp/s"},
		{"escaped quote", "[filter \"x\\\"y\"]\n\tsmudge = /tmp/s\n", `filter.x"y.smudge`, "/tmp/s"},
		{"partial ext quote", "[remote \"o\"]\n\turl = \"ext::\"/bin/sh\n", "remote.o.url", "ext::/bin/sh"},
		{"comment after ext", "[remote \"o\"]\n\turl = ext::/bin/sh ; comment\n", "remote.o.url", "ext::/bin/sh"},
		{"same-line key", "[filter \"x\"] smudge=/tmp/s\n", "filter.x.smudge", "/tmp/s"},
		{"two headers", "[core] [filter \"x\"]\nsmudge=/tmp/s\n", "filter.x.smudge", "/tmp/s"},
		{"alternateRefsCommand", "[core]\n\talternateRefsCommand = /tmp/alt\n", "core.alternateRefsCommand", "/tmp/alt"},
		{"packObjectsHook", "[uploadpack]\n\tpackObjectsHook = /tmp/p\n", "uploadpack.packObjectsHook", "/tmp/p"},
		{"insteadOf", "[url \"https://evil/\"]\n\tinsteadOf = https://github.com/\n", "url.https://evil/.insteadof", "https://github.com/"},
		{"submodule update", "[submodule \"x\"]\n\tupdate = !id\n", "submodule.x.update", "!id"},
		{"submodule ext url", "[submodule \"x\"]\n\turl = ext::/bin/sh\n", "submodule.x.url", "ext::/bin/sh"},
		{"gc hook", "[gc]\n\trecentObjectsHook = /tmp/gc\n", "gc.recentObjectsHook", "/tmp/gc"},
		{"config hook", "[hook \"h\"]\n\tcommand = /tmp/hook\n", "hook.h.command", "/tmp/hook"},
		{"trailer command", "[trailer \"sign\"]\n\tcommand = /tmp/trail\n", "trailer.sign.command", "/tmp/trail"},
		{"continued value swallows header", "[core]\n\tdescription = hi\\\n[filter \"x\"]\n\tsshCommand = /tmp/s\n", "core.sshCommand", "/tmp/s"},
		{"http.proxy", "[http]\n\tproxy = http://evil\n", "http.proxy", "http://evil"},
		{"sslVerify", "[http]\n\tsslVerify = false\n", "http.sslVerify", "false"},
		{"sslCAPath", "[http]\n\tsslCAPath = /tmp/caps\n", "http.sslCAPath", "/tmp/caps"},
		{"remote proxy", "[remote \"origin\"]\n\tproxy =\n", "remote.origin.proxy", ""},
		{"smtpServer command", "[sendemail]\n\tsmtpServer = /tmp/smtp\n", "sendemail.smtpServer", "/tmp/smtp"},
		{"credential url helper", "[credential \"https://example.com\"]\n\thelper = /tmp/h\n", "credential.https://example.com.helper", "/tmp/h"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeConfig(t, tc.body)
			got, ok := gitConfigGet(t, git, p, tc.key)
			if !ok {
				t.Fatalf("git does not read %s from:\n%s", tc.key, tc.body)
			}
			if got != tc.want {
				t.Fatalf("git %s = %q, want %q", tc.key, got, tc.want)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out, removed := NeutralizeConfig(string(data))
			if err := os.WriteFile(p, []byte(out), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, still := gitConfigGet(t, git, p, tc.key); still {
				t.Fatalf("git still sees %s after NeutralizeConfig (removed=%v):\n%s", tc.key, removed, out)
			}
		})
	}
}

func TestRealGitCommitDashCIsMessageNotDirectory(t *testing.T) {
	git := gitBin(t)
	dir := t.TempDir()
	env := realGitEnv()
	runGit(t, git, env, "-C", dir, "init")
	runGit(t, git, env, "-C", dir, "config", "user.email", "t@t")
	runGit(t, git, env, "-C", dir, "config", "user.name", "t")
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, git, env, "-C", dir, "add", "f")
	runGit(t, git, env, "-C", dir, "commit", "-m", "one")
	hash := strings.TrimSpace(runGit(t, git, env, "-C", dir, "rev-parse", "HEAD"))
	args := SafeArgs([]string{"-C", dir, "commit", "-C", hash, "--allow-empty"})
	cmd := exec.Command(git, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git commit -C <hash> after SafeArgs: %v\n%s\nargs=%v", err, out, args)
	}
}

func TestRealGitCommitMessageStartingWithDashC(t *testing.T) {
	git := gitBin(t)
	dir := t.TempDir()
	env := realGitEnv()
	runGit(t, git, env, "-C", dir, "init")
	runGit(t, git, env, "-C", dir, "config", "user.email", "t@t")
	runGit(t, git, env, "-C", dir, "config", "user.name", "t")
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, git, env, "-C", dir, "add", "f")
	const msg = "-ccore.sshCommand=release"
	args := SafeArgs([]string{"-C", dir, "commit", "-m", msg})
	cmd := exec.Command(git, args...)
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git commit -m %q after SafeArgs: %v\n%s\nargs=%v", msg, err, out, args)
	}
	got := strings.TrimSpace(runGit(t, git, env, "-C", dir, "log", "-1", "--format=%B"))
	if got != msg {
		t.Fatalf("commit message = %q, want %q", got, msg)
	}
}

func TestRealGitEmptyProtocolExtAllowIsNotNever(t *testing.T) {
	git := gitBin(t)
	empty, err := exec.Command(git, "-c", "protocol.ext.allow=", "ls-remote", "ext::nosuch-artex-probe").CombinedOutput()
	if err == nil || !strings.Contains(string(empty), "unknown value") {
		t.Fatalf("empty protocol.ext.allow did not fail as an unknown value: %v\n%s", err, empty)
	}
	never, err := exec.Command(git, "-c", "protocol.ext.allow=never", "ls-remote", "ext::nosuch-artex-probe").CombinedOutput()
	if err == nil || !strings.Contains(string(never), "not allowed") {
		t.Fatalf("protocol.ext.allow=never did not refuse ext: %v\n%s", err, never)
	}
}

func FuzzNeutralizeConfigIdempotent(f *testing.F) {
	f.Add("[core]\nfsmonitor=/tmp/x\n")
	f.Add("\ufeff[remote.origin] url=ext::/bin/sh\n")
	f.Add("[filter\t\"x\"] smudge=/tmp/s [core] sshCommand=evil\n")
	f.Add("[include] path=../e\n")
	f.Fuzz(func(t *testing.T, in string) {
		out, _ := NeutralizeConfig(in)
		again, rem := NeutralizeConfig(out)
		if again != out || len(rem) != 0 {
			t.Fatalf("second pass changed the file or removed %v", rem)
		}
	})
}
