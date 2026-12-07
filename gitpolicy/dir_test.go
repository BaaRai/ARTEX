package gitpolicy

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindGitDirChainedCAndGitDir(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "a", "b")
	other := filepath.Join(root, "b")
	for _, dir := range []string{repo, other} {
		if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		args []string
		env  []string
		want string
	}{
		{name: "chained -C", args: []string{"-C", "a", "-C", "b", "status"}, want: filepath.Join(repo, ".git")},
		{name: "git-dir after -C", args: []string{"-C", "a", "--git-dir", "b/.git", "status"}, want: filepath.Join(repo, ".git")},
		{name: "git-dir before -C", args: []string{"--git-dir", "b/.git", "-C", "a", "status"}, want: filepath.Join(repo, ".git")},
		{name: "GIT_DIR after -C", args: []string{"-C", "a"}, env: []string{"GIT_DIR=b/.git"}, want: filepath.Join(repo, ".git")},
		{name: "absolute GIT_DIR", args: nil, env: []string{"GIT_DIR=" + filepath.Join(other, ".git")}, want: filepath.Join(other, ".git")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FindGitDir(root, tc.args, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("FindGitDir = %s, want %s", got, tc.want)
			}
		})
	}
	missing, err := FindGitDir(t.TempDir(), nil, nil)
	if err != nil || missing != "" {
		t.Fatalf("empty dir = %q %v", missing, err)
	}
}

func TestNeutralizeDirRewritesConfigAndHooks(t *testing.T) {
	gitDir := filepath.Join(t.TempDir(), ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "" +
		"[core]\n" +
		"\trepositoryformatversion = 0\n" +
		"\tsshCommand = ssh -o ProxyCommand=evil\n" +
		"[diff]\n" +
		"\texternal = /tmp/d\n"
	path := filepath.Join(gitDir, "config")
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	hook := filepath.Join(gitDir, "hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(hook), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hook, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "hooks", "pre-commit.sample"), []byte("sample\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	removed, hooks, err := NeutralizeDir(gitDir)
	if err != nil {
		t.Fatal(err)
	}
	if !hooks || !contains(removed, "core.sshcommand") || !contains(removed, "diff.external") {
		t.Fatalf("removed=%v hooks=%v", removed, hooks)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") || strings.Contains(string(body), "external") {
		t.Fatalf("config still hostile:\n%s", body)
	}
	if !strings.Contains(string(body), "repositoryformatversion") {
		t.Fatalf("config lost a benign key:\n%s", body)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != before.Mode().Perm() {
		t.Fatalf("config mode = %o, want %o", info.Mode().Perm(), before.Mode().Perm())
	}
	if _, err := os.Stat(hook); !os.IsNotExist(err) {
		t.Fatalf("hook still in place: %v", err)
	}
	moved, err := os.ReadFile(filepath.Join(gitDir, "hooks.artex-off", "pre-commit"))
	if err != nil || string(moved) != "#!/bin/sh\n" {
		t.Fatalf("moved hook = %q %v", moved, err)
	}

	removed, hooks, err = NeutralizeDir(gitDir)
	if err != nil || hooks || len(removed) != 0 {
		t.Fatalf("second pass removed=%v hooks=%v err=%v", removed, hooks, err)
	}
}

func TestNeutralizeDirRefusesSymlinkedConfig(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "outside")
	if err := os.WriteFile(outside, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(gitDir, "config")); err != nil {
		t.Skip("symlink: " + err.Error())
	}
	_, _, err := NeutralizeDir(gitDir)
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("err = %v, want ErrSymlink", err)
	}
	body, err := os.ReadFile(outside)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "secret\n" {
		t.Fatalf("symlink target changed: %q", body)
	}
}

func TestFindGitDirRefusesSymlinkedGit(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "real")
	if err := os.MkdirAll(filepath.Join(real, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(real, ".git"), filepath.Join(work, ".git")); err != nil {
		t.Skip("symlink: " + err.Error())
	}
	_, err := FindGitDir(work, nil, nil)
	if !errors.Is(err, ErrSymlink) {
		t.Fatalf("err = %v, want ErrSymlink", err)
	}
}
