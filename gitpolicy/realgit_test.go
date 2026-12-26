package gitpolicy

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gitBin(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not on PATH")
	}
	return bin
}

// realGitEnv returns the process environment with repository-selection
// variables removed, so a test running inside a hook or another repository
// targets only its own temp directory.
func realGitEnv() []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+16)
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR",
			"GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES":
			continue
		}
		out = append(out, kv)
	}
	return append(out, EnvHost()...)
}

func runGit(t *testing.T, git string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(git, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestRealGitStatusWithSafeArgs(t *testing.T) {
	git := gitBin(t)
	dir := t.TempDir()
	env := realGitEnv()
	runGit(t, git, env, "-C", dir, "init")
	cfg := filepath.Join(dir, ".git", "config")
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(string(body)+"[core]\n\tfsmonitor = /tmp/fs\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	gitDir, err := FindGitDir(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeDir(gitDir); err != nil {
		t.Fatal(err)
	}
	args := SafeArgs([]string{"-C", dir, "status"})
	cmd := exec.Command(git, args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git status after SafeArgs: %v\n%s", err, out)
	}
}

func TestRealGitVersionWithSafeArgs(t *testing.T) {
	git := gitBin(t)
	for _, args := range [][]string{{"--version"}, {"-v"}, {"-C", t.TempDir(), "--version"}} {
		got := SafeArgs(args)
		versionAt := -1
		for i, arg := range got {
			if arg == "--version" || arg == "-v" {
				versionAt = i
				break
			}
		}
		if versionAt < 0 {
			t.Fatalf("SafeArgs(%q) dropped the version flag: %q", args, got)
		}
		for i, arg := range got {
			if arg == "-c" && i+1 < len(got) && i+2 > versionAt {
				t.Fatalf("SafeArgs(%q) placed an override after the version flag: %q", args, got)
			}
		}
		out := runGit(t, git, realGitEnv(), got...)
		if !strings.Contains(out, "git version") {
			t.Fatalf("git %q output = %q, want version", got, out)
		}
	}
}

func TestRealGitUploadPackWithSafeArgs(t *testing.T) {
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
	runGit(t, git, env, "-C", dir, "commit", "-m", "t")
	args := SafeArgs([]string{"upload-pack", dir})
	if args[len(args)-2] != "upload-pack" && args[len(args)-1] != dir {
		t.Fatalf("upload-pack is not the subcommand: %v", args)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, git, args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader("")
	out, err := cmd.CombinedOutput()
	text := string(out)
	if ctx.Err() == context.DeadlineExceeded {
		if !strings.Contains(text, "HEAD") {
			t.Fatalf("upload-pack timed out without advertising refs:\n%s", text)
		}
		return
	}
	if !strings.Contains(text, "HEAD") {
		t.Fatalf("git upload-pack: %v\n%s", err, text)
	}
}

func TestRealGitKeepsAllowedInheritedConfigParameters(t *testing.T) {
	git := gitBin(t)
	dir := t.TempDir()
	const inherited = `'user.name=Legacy' 'user.name'='Ada O'\''Neil'\!'' 'test.implicit'= 'test.empty'='' 'http.sslVerify'='false' 'http.https://example.invalid/?a=b.sslVerify'='false'`
	env := ScrubEnv(append(realGitEnv(), gitConfigParametersEnv+"="+inherited))
	env = append(env, EnvHost()...)

	if got := runGit(t, git, env, "-C", dir, "config", "--get-all", "user.name"); strings.ReplaceAll(got, "\r\n", "\n") != "Legacy\nAda O'Neil!\n" {
		t.Fatalf("inherited user.name = %q", got)
	}
	if got := runGit(t, git, env, "-C", dir, "config", "--type=bool", "--get", "test.implicit"); strings.TrimSpace(got) != "true" {
		t.Fatalf("inherited implicit boolean = %q", got)
	}
	text := runGit(t, git, env, "-C", dir, "config", "--null", "--list")
	if !strings.Contains(text, "test.empty\n\x00") || strings.Contains(text, "sslverify") {
		t.Fatalf("inherited empty value or Git safety policy changed: %q", text)
	}
}
