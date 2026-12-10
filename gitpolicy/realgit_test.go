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
	env := append(os.Environ(), EnvHost()...)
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

func TestRealGitUploadPackWithSafeArgs(t *testing.T) {
	git := gitBin(t)
	dir := t.TempDir()
	env := append(os.Environ(), EnvHost()...)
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
