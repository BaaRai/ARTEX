package gitpolicy

import (
	"errors"
	"fmt"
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

func TestJoinNoFollowChecksSymlinkBeforeDotDot(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	target := filepath.Join(outside, "target")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlink: " + err.Error())
	}
	raw := strings.Join([]string{"link", "..", "target"}, string(os.PathSeparator))
	if _, err := joinNoFollow(root, raw); !errors.Is(err, ErrSymlink) {
		t.Fatalf("joinNoFollow error = %v, want ErrSymlink", err)
	}
}

// A symlink that is not the last component still has to be reported as a
// symlink. Opening it with O_DIRECTORY makes Linux answer ENOTDIR, and the
// wrapper's containment checks key off ErrSymlink.
func TestResolveNoFollowRefusesIntermediateSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(filepath.Join(outside, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlink: " + err.Error())
	}
	if _, err := resolveNoFollow(filepath.Join(link, "inner")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("resolveNoFollow error = %v, want ErrSymlink", err)
	}
}

func TestRefuseSymlinkPathRefusesIntermediateSymlink(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(filepath.Join(outside, "inner"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "inner", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("symlink: " + err.Error())
	}
	if err := refuseSymlinkPath(filepath.Join(link, "inner", "config")); !errors.Is(err, ErrSymlink) {
		t.Fatalf("refuseSymlinkPath error = %v, want ErrSymlink", err)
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

// The host guard must not rewrite a user's repository merely because a task
// lives below the project directory, even when a Git command is refused.
func TestNeutralizeHostPreservesAncestorMetadata(t *testing.T) {
	project := t.TempDir()
	gitDir := filepath.Join(project, ".git")
	work := filepath.Join(project, "tasks", "1", "main")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	assertUnchanged := writeReviewMetadata(t, gitDir)
	if _, _, err := NeutralizeHost(work, "pwd", nil); err != nil {
		t.Fatal(err)
	}
	assertUnchanged()
	if _, _, err := NeutralizeHost(work, "git --version", nil); err != nil {
		t.Fatal(err)
	}
	assertUnchanged()
	if _, _, err := NeutralizeHost(work, "git status", nil); !errors.Is(err, errOutsideWorkspace) {
		t.Fatalf("ancestor repo must be refused: %v", err)
	}
	assertUnchanged()
	// An interactive shell's later cwd does not become its owned workspace.
	if _, _, err := NeutralizeHostDirs(work, []string{project}, "pwd", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeHostDirs(work, []string{project}, "git status", nil); !errors.Is(err, errOutsideWorkspace) {
		t.Fatalf("shell outside its workspace must be refused: %v", err)
	}
	assertUnchanged()
	if _, _, err := NeutralizePython(work, "print('hello')", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizePython(work, `import subprocess
subprocess.run(["git", "status"])`, nil); !errors.Is(err, errOutsideWorkspace) {
		t.Fatalf("Python use of ancestor repo must be refused: %v", err)
	}
	assertUnchanged()
}

func TestNeutralizeHostPreviewPreservesMetadata(t *testing.T) {
	root := t.TempDir()
	assertUnchanged := writeReviewMetadata(t, filepath.Join(root, ".git"))
	if _, _, err := NeutralizeHostDirs("", []string{root}, "pwd", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizePythonWithin("", root, "print('hello')", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeHostDirs("", []string{root}, "git status", nil); !errors.Is(err, errOutsideWorkspace) {
		t.Fatalf("Git without an owned workspace must be refused: %v", err)
	}
	assertUnchanged()
}

func TestNeutralizeHostPreflightsLinkedMetadata(t *testing.T) {
	for _, link := range []string{"gitfile", "commondir", "nested commondir", "worktree backlink"} {
		t.Run(link, func(t *testing.T) {
			root := t.TempDir()
			work := filepath.Join(root, "task")
			other := filepath.Join(root, "task-external", ".git")
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
			assertOther := writeReviewMetadata(t, other)
			gitDir := filepath.Join(work, ".git")
			if link == "gitfile" {
				if err := os.WriteFile(gitDir, []byte("gitdir: "+other+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				assertLocal := writeReviewMetadata(t, gitDir)
				defer assertLocal()
				meta := gitDir
				name := "commondir"
				if link == "nested commondir" {
					meta = filepath.Join(gitDir, "modules", "sub")
				} else if link == "worktree backlink" {
					meta = filepath.Join(gitDir, "worktrees", "feature")
					name = "gitdir"
					if err := os.MkdirAll(meta, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(meta, "commondir"), []byte("../..\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.MkdirAll(meta, 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(meta, name), []byte(other+"\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, _, err := NeutralizeHost(work, "pwd", nil); err != nil {
				t.Fatal(err)
			}
			if _, _, err := NeutralizeHost(work, "git status", nil); !errors.Is(err, errOutsideWorkspace) {
				t.Fatalf("external linked metadata must be refused: %v", err)
			}
			assertOther()
		})
	}
}

func writeReviewMetadata(t *testing.T, gitDir string) func() {
	t.Helper()
	config := "[alias]\n\tst = status\n[submodule \"docs\"]\n\turl = ../docs\n"
	hook := "local review fixture\n"
	files := map[string]string{
		filepath.Join(gitDir, "config"):              config,
		filepath.Join(gitDir, "hooks", "pre-commit"): hook,
	}
	for name, content := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		for name, want := range files {
			got, err := os.ReadFile(name)
			if err != nil || string(got) != want {
				t.Fatalf("host metadata changed: %s (err=%v)", name, err)
			}
		}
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

// A service subcommand can be handed a repository positionally while GIT_DIR or
// --git-dir names another one. Which repository Git opens depends on the
// subcommand and the version, so discovery has to report both.
func TestDiscoverGitDirsCoversSelectorAndOperand(t *testing.T) {
	root := t.TempDir()
	bare := func(name string) string {
		dir := filepath.Join(root, name)
		for _, sub := range []string{"refs", "objects"} {
			if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	safe := bare("safe.git")
	target := bare("target.git")

	dirs, err := DiscoverGitDirs(root, []string{"receive-pack", "--advertise-refs", "target.git"}, []string{"GIT_DIR=" + safe})
	if err != nil {
		t.Fatal(err)
	}
	if !containsDir(dirs, safe) || !containsDir(dirs, target) {
		t.Fatalf("DiscoverGitDirs = %q, want both %q and %q", dirs, safe, target)
	}

	// Without a service operand discovery stays single-valued.
	dirs, err = DiscoverGitDirs(root, []string{"-C", "target.git", "status"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(dirs) != 1 || dirs[0] != target {
		t.Fatalf("DiscoverGitDirs = %q, want only %q", dirs, target)
	}

	// Neutralizing the union also reaches the operand through the host path.
	cfg := filepath.Join(target, "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeHost(root, "git receive-pack --advertise-refs target.git", []string{"GIT_DIR=" + safe}); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") {
		t.Fatalf("service operand beside GIT_DIR kept sshCommand:\n%s", body)
	}
}

// A chdir inside a branch the analysis cannot prove was taken must not replace
// the only known directory: the git -C that follows can run from either one.
func TestNeutralizePythonKeepsConditionalChdirCandidates(t *testing.T) {
	root := t.TempDir()
	inner := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(filepath.Join(inner, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	top := filepath.Join(root, "b")
	if err := os.MkdirAll(filepath.Join(top, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	hostile := "[core]\n\tsshCommand = evil\n"
	bottomCfg := filepath.Join(inner, ".git", "config")
	topCfg := filepath.Join(top, ".git", "config")
	for _, cfg := range []string{bottomCfg, topCfg} {
		if err := os.WriteFile(cfg, []byte(hostile), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code := "if False:\n    os.chdir(\"a\")\nimport subprocess\nsubprocess.run([\"git\", \"-C\", \"b\", \"fetch\"])\n"
	if _, _, err := NeutralizePython(root, code, nil); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range []string{bottomCfg, topCfg} {
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "sshCommand") {
			t.Fatalf("%s kept sshCommand after a conditional chdir:\n%s", cfg, body)
		}
	}
}

// os.chdir(path) with a literal binding names a real directory, and a repository
// reached only through it still has to be neutralized.
func TestNeutralizePythonResolvesLiteralChdirVariable(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(repo, ".git", "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\tfsmonitor = /tmp/fs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := "path = \"repo\"\nimport os\nos.chdir(path)\n"
	if _, _, err := NeutralizePython(root, code, nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "fsmonitor") {
		t.Fatalf("literal chdir variable left fsmonitor:\n%s", body)
	}
}

func TestCommandCwdFollowsCd(t *testing.T) {
	root := t.TempDir()
	want := filepath.Join(root, "repo")
	if err := os.Mkdir(want, 0o700); err != nil {
		t.Fatal(err)
	}
	got := CommandCwd(root, "cd repo\ngit status")
	if got != want {
		t.Fatalf("CommandCwd = %q, want %q", got, want)
	}
}

func TestCommandCwdsKeepsEveryPossibleDirectory(t *testing.T) {
	start := t.TempDir()
	other := filepath.Join(start, "other")
	repo := filepath.Join(start, "repo")
	for _, dir := range []string{repo, filepath.Join(other, "repo")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name       string
		command    string
		definite   string
		candidates []string
	}{
		{"top-level cd", "cd repo\ngit status", repo, []string{repo}},
		{"cd option terminator", "cd -- repo\ngit status", repo, []string{repo}},
		{"cd physical flag", "cd -P repo\ngit status", repo, []string{repo}},
		{"skipped conditional cd", "false && cd other", "", []string{start, other}},
		{"fallback cd after a failing cd", "cd other || cd repo", "", []string{other, repo, filepath.Join(other, "repo")}},
		{"conditional cd in if", "if test -d other; then cd other; fi", "", []string{start, other}},
		{"subshell cd does not leak", "(cd other); pwd", start, []string{start}},
		{"pipeline cd does not leak", "cd other | cat", start, []string{start}},
		{"non-literal cd is unknown", `cd "$DIR"`, "", []string{start}},
		{"parse failure is unknown", "if then", "", []string{start}},
		{"one iteration", "for d in a; do cd other; done", "", []string{start, other}},
		{"two iterations", "for d in a b; do cd other; done", "", []string{start, other, filepath.Join(other, "other")}},
		{"failed cd", "cd missing", "", []string{start, filepath.Join(start, "missing")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			definite, got := CommandCwds([]string{start}, tc.command)
			if definite != tc.definite {
				t.Fatalf("definite = %q, want %q", definite, tc.definite)
			}
			if len(got) != len(tc.candidates) {
				t.Fatalf("candidates = %v, want %v", got, tc.candidates)
			}
			for _, want := range tc.candidates {
				if !containsDir(got, want) {
					t.Fatalf("candidates = %v, missing %q", got, want)
				}
			}
		})
	}
}

// A cd that fails leaves the shell where it was, so the || branch runs from
// there. The repository reached that way has to be neutralized too.
func TestNeutralizeHostCoversFallbackCdTarget(t *testing.T) {
	root := t.TempDir()
	cfgs := []string{}
	for _, name := range []string{"a", "b"} {
		git := filepath.Join(root, name, ".git")
		if err := os.MkdirAll(git, 0o755); err != nil {
			t.Fatal(err)
		}
		cfg := filepath.Join(git, "config")
		if err := os.WriteFile(cfg, []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfgs = append(cfgs, cfg)
	}
	if _, _, err := NeutralizeHost(root, "cd a || cd b\ngit status", nil); err != nil {
		t.Fatal(err)
	}
	for _, cfg := range cfgs {
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "sshCommand") {
			t.Fatalf("%s kept sshCommand:\n%s", cfg, body)
		}
	}
}

const testRepoConfig = "[core]\n\tfsmonitor = unused\n"

func writeRepoConfig(t *testing.T, root string) string {
	t.Helper()
	git := filepath.Join(root, ".git")
	if err := os.MkdirAll(git, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(git, "config")
	if err := os.WriteFile(cfg, []byte(testRepoConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestNeutralizeHostTracksFailedAndRepeatedCd(t *testing.T) {
	for _, tc := range []struct{ name, command, repo string }{
		{"failed cd", "cd missing; git -C repo status", "repo"},
		{"second iteration", "for i in 1 2; do cd nested; git status; done", "nested/nested"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			cfg := writeRepoConfig(t, filepath.Join(root, tc.repo))
			if _, _, err := NeutralizeHost(root, tc.command, nil); err != nil {
				t.Fatal(err)
			}
			if b, err := os.ReadFile(cfg); err != nil || strings.Contains(string(b), "fsmonitor") {
				t.Fatalf("missed repository after cd: %q, %v", b, err)
			}
		})
	}
}

func TestNeutralizeHostRefusesDirectoryOverflow(t *testing.T) {
	var script strings.Builder
	script.WriteString("case $choice in ")
	for i := 0; i <= maxCwdCandidates; i++ {
		fmt.Fprintf(&script, "%d) cd repo%d ;; ", i, i)
	}
	script.WriteString("esac; git status")
	root := t.TempDir()
	cfg := writeRepoConfig(t, root)
	if _, _, err := NeutralizeHost(root, script.String(), nil); !errors.Is(err, errCwdLimit) {
		t.Fatal("accepted a command after losing a possible working directory")
	}
	if _, _, err := NeutralizePython(root, fmt.Sprintf("os.system(%q)", script.String()), nil); !errors.Is(err, errCwdLimit) {
		t.Fatal("accepted a shell command with an incomplete directory set via Python")
	}
	if b, err := os.ReadFile(cfg); err != nil || string(b) != testRepoConfig {
		t.Fatalf("modified config on an incomplete scan: %q, %v", b, err)
	}
}

func TestCommandCwdsFromSeveralStarts(t *testing.T) {
	root := string(filepath.Separator)
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	definite, got := CommandCwds([]string{a, b}, "cd repo")
	if definite != "" {
		t.Fatalf("definite = %q, want empty", definite)
	}
	for _, want := range []string{filepath.Join(a, "repo"), filepath.Join(b, "repo")} {
		if !containsDir(got, want) {
			t.Fatalf("candidates = %v, missing %q", got, want)
		}
	}
}

func TestFindGitDirDiscoversBareRepository(t *testing.T) {
	root := t.TempDir()
	bare := filepath.Join(root, "repo.git")
	for _, dir := range []string{filepath.Join(bare, "objects", "pack"), filepath.Join(bare, "refs", "heads")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bare, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := FindGitDir(filepath.Join(bare, "objects", "pack"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != bare {
		t.Fatalf("FindGitDir = %q, want bare repository %q", got, bare)
	}

	decoy := filepath.Join(root, "decoy")
	if err := os.MkdirAll(filepath.Join(decoy, "objects"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(decoy, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := FindGitDir(decoy, nil, nil); err != nil || got != "" {
		t.Fatalf("decoy directory matched: %q %v", got, err)
	}
}

func TestFindGitDirResolvesServiceOperand(t *testing.T) {
	root := t.TempDir()
	bare := filepath.Join(root, "repo.git")
	for _, dir := range []string{filepath.Join(bare, "objects", "pack"), filepath.Join(bare, "refs", "heads")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bare, "HEAD"), []byte("ref: refs/heads/main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	worktree := filepath.Join(root, "worktree")
	gitDir := filepath.Join(worktree, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"upload-pack", "repo.git"}, bare},
		{[]string{"upload-pack", "repo"}, bare},
		{[]string{"upload-pack", "--strict", "--timeout=5", "repo.git"}, bare},
		{[]string{"upload-pack", "--", "repo.git"}, bare},
		{[]string{"receive-pack", "worktree"}, gitDir},
		{[]string{"upload-archive", "--format=tar", "repo.git"}, bare},
		{[]string{"upload-pack", "missing"}, ""},
		{[]string{"echo", "upload-pack", "repo.git"}, ""},
	} {
		got, err := FindGitDir(root, tc.args, nil)
		if err != nil {
			t.Fatalf("FindGitDir(%q): %v", tc.args, err)
		}
		if got != tc.want {
			t.Fatalf("FindGitDir(%q) = %q, want %q", tc.args, got, tc.want)
		}
	}

	if err := os.WriteFile(filepath.Join(bare, "config"), []byte("[uploadpack]\n\tpackObjectsHook = /tmp/hook\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NeutralizeHost(root, "git upload-pack repo.git", nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(bare, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "packObjectsHook") {
		t.Fatalf("service operand kept packObjectsHook:\n%s", body)
	}
}

func TestFindGitDirWalksBeyond40Levels(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	deep := root
	for i := 0; i < 45; i++ {
		deep = filepath.Join(deep, "d")
	}
	if err := os.MkdirAll(deep, 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := FindGitDir(deep, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != gitDir {
		t.Fatalf("FindGitDir = %q, want %q", got, gitDir)
	}
}

func TestFindGitDirAcceptsGitfileSelectors(t *testing.T) {
	root := t.TempDir()
	realGit := filepath.Join(root, "real.git")
	if err := os.MkdirAll(realGit, 0o755); err != nil {
		t.Fatal(err)
	}
	wt := filepath.Join(root, "wt")
	if err := os.MkdirAll(wt, 0o755); err != nil {
		t.Fatal(err)
	}
	gitfile := filepath.Join(wt, ".git")
	if err := os.WriteFile(gitfile, []byte("gitdir: "+realGit+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		args []string
		env  []string
	}{
		{"--git-dir", []string{"--git-dir", "wt/.git", "status"}, nil},
		{"GIT_DIR", nil, []string{"GIT_DIR=wt/.git"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FindGitDir(root, tc.args, tc.env)
			if err != nil {
				t.Fatal(err)
			}
			if got != realGit {
				t.Fatalf("FindGitDir = %q, want %q", got, realGit)
			}
		})
	}
}

func TestNeutralizeHostCommandLocalGitDir(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(gitDir, "config")
	for _, cmd := range []string{"GIT_DIR=repo/.git git diff", "git --git-dir repo/.git diff"} {
		if err := os.WriteFile(cfg, []byte("[diff]\n\texternal = /tmp/d\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := NeutralizeHost(root, cmd, nil); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "external") {
			t.Fatalf("%s left diff.external:\n%s", cmd, body)
		}
	}
}

func TestNeutralizeHostSubshellCdDoesNotLeak(t *testing.T) {
	root := t.TempDir()
	decoy := filepath.Join(root, "a", "b", ".git")
	target := filepath.Join(root, "b", ".git")
	for _, dir := range []string{decoy, target} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "config"), []byte("[diff]\n\texternal = /tmp/d\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := NeutralizeHost(root, "(cd a); git -C b diff", nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(target, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "external") {
		t.Fatalf("subshell cd hid the real target repository:\n%s", body)
	}
	decoyBody, err := os.ReadFile(filepath.Join(decoy, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(decoyBody), "external") {
		t.Fatalf("subshell cd leaked into the parent scope:\n%s", decoyBody)
	}
}

func TestNeutralizeHostAnalyzesCommandAndProcessSubstitutions(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(gitDir, "config")
	commands := []string{
		`printf '%s' "$(git -C repo diff)"`,
		"printf '%s' `git -C repo diff`",
		"cat <(git -C repo diff)",
		"value=$(git -C repo diff)",
		"cat < <(git -C repo diff)",
		"value=$(cd repo && git status)",
	}
	for _, command := range commands {
		if err := os.WriteFile(cfg, []byte("[diff]\n\texternal = /tmp/d\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := NeutralizeHost(root, command, nil); err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "external") {
			t.Fatalf("%s left diff.external:\n%s", command, body)
		}
	}
}

func TestNeutralizePythonComposesChdirs(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, "a", "b", ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(gitDir, "config")
	for _, code := range []string{
		"import os\nos.chdir('a')\nos.chdir(\"b\")\n",
		"import os, subprocess\nos.chdir('a')\nsubprocess.run(['git', '-C', 'b', 'diff'])\n",
	} {
		if err := os.WriteFile(cfg, []byte("[diff]\n\texternal = /tmp/d\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := NeutralizePython(root, code, nil); err != nil {
			t.Fatalf("%q: %v", code, err)
		}
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "external") {
			t.Fatalf("%q left diff.external:\n%s", code, body)
		}
	}
}

func TestNeutralizePythonIgnoresCommentsAndInertStrings(t *testing.T) {
	root := t.TempDir()
	decoy := filepath.Join(root, "decoy")
	if err := os.MkdirAll(filepath.Join(decoy, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(decoy, ".git", "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\tfsmonitor = keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code := `# os.chdir("decoy")
# subprocess.run(["git", "-C", "decoy", "status"])
note = "os.chdir('decoy')"
text = """git -C decoy status
subprocess.run(["git", "-C", "decoy", "status"])
"""
print("subprocess.run(['git', '-C', 'decoy', 'status'])")
os.system("echo git -C decoy status")
subprocess.run(["echo", "git", "-C", "decoy", "status"])
`
	if _, _, err := NeutralizePython(root, code, nil); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "fsmonitor") {
		t.Fatalf("inert Python text neutralized a decoy repository:\n%s", body)
	}
}

func TestNeutralizePythonFindsExecutedGitCommands(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(repo, ".git", "config")
	for _, code := range []string{
		`import subprocess
subprocess.run("git -C repo status", shell=True)
`,
		`import os
cmd = "cd repo && git status"
os.system(cmd)
`,
		`import subprocess
argv = ["git", "-C", "repo", "status"]
subprocess.run(argv)
`,
		`import subprocess
subprocess.run(["git", "-C", "repo", "status"])
`,
		`import subprocess
subprocess.run(("git", "-C", "repo", "status"))
`,
	} {
		if err := os.WriteFile(cfg, []byte("[diff]\n\texternal = /tmp/d\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := NeutralizePython(root, code, nil); err != nil {
			t.Fatalf("%q: %v", code, err)
		}
		body, err := os.ReadFile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "external") {
			t.Fatalf("%q left diff.external:\n%s", code, body)
		}
	}
}

func TestIsLocalShellCommandThroughEnvLauncher(t *testing.T) {
	for _, tc := range []struct {
		command string
		want    bool
	}{
		{"env TERM=xterm bash --norc", true},
		{"env -i TERM=xterm /bin/bash --norc", true},
		{"env -- bash --norc", true},
		{"command env TERM=xterm bash --norc", true},
		{"env TERM=xterm ssh user@example.test", false},
		{"ssh user@example.test bash", false},
		{"env -S 'bash --norc'", false}, // unsupported env split-string form is not guessed.
	} {
		t.Run(tc.command, func(t *testing.T) {
			if got := IsLocalShellCommand(tc.command); got != tc.want {
				t.Fatalf("IsLocalShellCommand(%q) = %v, want %v", tc.command, got, tc.want)
			}
		})
	}
}
