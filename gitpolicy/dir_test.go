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

func TestFindGitDirIgnoresCommitC(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.Mkdir(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := FindGitDir(root, []string{"commit", "-C", "deadbeef"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != gitDir {
		t.Fatalf("FindGitDir = %s, want %s (commit -C is not a directory)", got, gitDir)
	}
}

func TestNeutralizeDirCommondirWorktreeAndModule(t *testing.T) {
	root := t.TempDir()
	mainGit := filepath.Join(root, "main.git")
	if err := os.Mkdir(mainGit, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainGit, "config"), []byte("[core]\n\tfsmonitor = /tmp/m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(root, "wt.git")
	if err := os.Mkdir(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "commondir"), []byte("../main.git\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "config"), []byte("[extensions]\n\tworktreeConfig = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "config.worktree"), []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mod := filepath.Join(mainGit, "modules", "sub")
	if err := os.MkdirAll(mod, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mod, "config"), []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, _, err := NeutralizeDir(wt)
	if err != nil {
		t.Fatal(err)
	}
	if !contains(removed, "core.fsmonitor") || !contains(removed, "core.sshcommand") {
		t.Fatalf("removed %v", removed)
	}
	for _, p := range []string{
		filepath.Join(mainGit, "config"),
		filepath.Join(wt, "config.worktree"),
		filepath.Join(mod, "config"),
	} {
		body, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "fsmonitor") || strings.Contains(string(body), "sshCommand") {
			t.Fatalf("%s still hostile:\n%s", p, body)
		}
	}
}

func TestNeutralizeHostCdAndGitC(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(repo, ".git", "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\tfsmonitor = /tmp/fs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeHost(root, "cd repo && git checkout .", nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "fsmonitor") {
		t.Fatalf("cd repo still hostile:\n%s", body)
	}
	if err := os.WriteFile(cfg, []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeHost(root, "git -C repo status", nil); err != nil {
		t.Fatal(err)
	}
	body, err = os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") {
		t.Fatalf("git -C still hostile:\n%s", body)
	}
}

func TestNeutralizeDirWorktreeWithoutLocalConfig(t *testing.T) {
	root := t.TempDir()
	mainGit := filepath.Join(root, "main.git")
	wt := filepath.Join(mainGit, "worktrees", "feature")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mainGit, "config"), []byte("[extensions]\n\tworktreeConfig = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "commondir"), []byte("../..\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wt, "config.worktree"), []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeDir(mainGit); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(wt, "config.worktree"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") {
		t.Fatalf("config.worktree still hostile:\n%s", body)
	}
}

func TestNeutralizePythonChdirAndGitC(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(repo, ".git", "config")
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("[core]\n\tfsmonitor = /tmp/fs\n")
	if _, _, err := NeutralizePython(root, "import os\nos.chdir(\"repo\")\n", nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "fsmonitor") {
		t.Fatalf("os.chdir left fsmonitor:\n%s", body)
	}
	write("[core]\n\tsshCommand = evil\n")
	if _, _, err := NeutralizePython(root, "import subprocess\nsubprocess.run([\"git\", \"-C\", \"repo\", \"status\"])\n", nil); err != nil {
		t.Fatal(err)
	}
	body, err = os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") {
		t.Fatalf("git -C in python left sshCommand:\n%s", body)
	}
}

func TestCommandCwdFollowsCd(t *testing.T) {
	got := CommandCwd("/work", "cd repo\ngit status")
	want := filepath.Join("/work", "repo")
	if got != want {
		t.Fatalf("CommandCwd = %q, want %q", got, want)
	}
}
