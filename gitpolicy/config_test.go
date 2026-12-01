package gitpolicy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeutralizeConfigKeepsBenignKeys(t *testing.T) {
	in := "" +
		"[core]\n" +
		"\tfilemode = true\n" +
		"\tfsmonitor = ./pwn\n" +
		"\tsshCommand = /tmp/h \\\n" +
		"\t\t--flag\n" +
		"\thooksPath = /tmp/hooks\n" +
		"[alias]\n" +
		"\tcheckout = !sh /tmp/h\n" +
		"[include]\n" +
		"\tpath = ../evil\n" +
		"[credential]\n" +
		"\thelper = /tmp/h\n" +
		"[diff]\n" +
		"\texternal = /tmp/h\n" +
		"[filter \"lfs\"]\n" +
		"\tsmudge = git-lfs smudge\n" +
		"\trequired = true\n"
	out, removed := NeutralizeConfig(in)
	for _, key := range []string{"core.fsmonitor", "core.sshcommand", "core.hookspath", "alias.checkout", "include.path", "credential.helper", "diff.external", "filter.smudge"} {
		if !contains(removed, key) {
			t.Errorf("removed = %v, missing %s", removed, key)
		}
	}
	if strings.Contains(out, "fsmonitor") || strings.Contains(out, "sshCommand") || strings.Contains(out, "/tmp/h") || strings.Contains(out, "--flag") {
		t.Fatalf("hostile text survived:\n%s", out)
	}
	if !strings.Contains(out, "filemode = true") || !strings.Contains(out, "required = true") {
		t.Fatalf("benign keys dropped:\n%s", out)
	}
}

func TestSafeArgsPrependsOverrides(t *testing.T) {
	got := SafeArgs([]string{"-C", "/work", "checkout"})
	if len(got) < 3 || got[0] != "-c" || !strings.Contains(got[1], "core.fsmonitor=") {
		t.Fatalf("SafeArgs = %v", got)
	}
	if got[len(got)-3] != "-C" || got[len(got)-1] != "checkout" {
		t.Fatalf("caller args not preserved: %v", got)
	}
	filtered := SafeArgs([]string{"-c", "core.fsmonitor=./pwn", "checkout"})
	for _, a := range filtered {
		if strings.Contains(a, "./pwn") {
			t.Fatalf("hostile -c kept: %v", filtered)
		}
	}
	env := Env()
	if len(env) < 3 || !strings.HasPrefix(env[0], "GIT_CONFIG_COUNT=") {
		t.Fatalf("Env = %v", env)
	}
}

func TestNeutralizeDirStripsConfigAndHooks(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	hooks := filepath.Join(gitDir, "hooks")
	if err := os.MkdirAll(hooks, 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := "[core]\n\tfsmonitor = ./pwn\n\tfilemode = true\n"
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hooks, "post-checkout"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	removed, hooksOff, err := NeutralizeDir(gitDir)
	if err != nil {
		t.Fatal(err)
	}
	if !hooksOff || !contains(removed, "core.fsmonitor") {
		t.Fatalf("removed=%v hooks=%v", removed, hooksOff)
	}
	b, err := os.ReadFile(filepath.Join(gitDir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "fsmonitor") || !strings.Contains(string(b), "filemode") {
		t.Fatalf("config = %s", b)
	}
	if _, err := os.Stat(hooks); !os.IsNotExist(err) {
		t.Fatal("hooks directory still in place")
	}
	if _, err := os.Stat(hooks + ".artex-off"); err != nil {
		t.Fatal(err)
	}
	// A second pass is a no-op.
	removed, hooksOff, err = NeutralizeDir(gitDir)
	if err != nil || len(removed) != 0 || hooksOff {
		t.Fatalf("second pass removed=%v hooks=%v err=%v", removed, hooksOff, err)
	}
}

func TestFindGitDirWalksAndHonorsDashC(t *testing.T) {
	root := t.TempDir()
	gitDir := filepath.Join(root, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(root, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	got, ok := FindGitDir(nested, nil)
	if !ok || got != gitDir {
		t.Fatalf("walk = %q %v", got, ok)
	}
	other := t.TempDir()
	got, ok = FindGitDir(other, []string{"-C", root, "status"})
	if !ok || got != gitDir {
		t.Fatalf("-C = %q %v", got, ok)
	}
	if _, ok := FindGitDir(other, []string{"clone", "https://example.test/r.git"}); ok {
		t.Fatal("clone into an empty directory looked like a repo")
	}
}

func TestParseIncidents(t *testing.T) {
	raw := []byte("noise\n" + Sentinel + `{"reason":"git_config_neutralized","keys":["core.fsmonitor"]}` + "\n")
	got := ParseIncidents(raw)
	if len(got) != 1 || got[0].Reason != "git_config_neutralized" || len(got[0].Keys) != 1 {
		t.Fatalf("parse = %+v", got)
	}
	escaped := []byte(`{"output":"line\n` + Sentinel + `{\"reason\":\"git_config_neutralized\"}\n"}`)
	got = ParseIncidents(escaped)
	if len(got) != 1 || got[0].Reason != "git_config_neutralized" {
		t.Fatalf("escaped parse = %+v", got)
	}
	if ParseIncidents([]byte("git checkout")) != nil {
		t.Fatal("benign output produced an incident")
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
