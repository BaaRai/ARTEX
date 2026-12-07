package gitpolicy

import (
	"os"
	"strings"
	"testing"
)

func TestNeutralizeConfigDropsSameLineKeysAndNamedBypasses(t *testing.T) {
	in := "" +
		"[core] # comment kept\n" +
		"\trepositoryformatversion = 0\n" +
		"\tfsmonitor = /tmp/fs\n" +
		"\tpager = less\n" +
		"[filter \"x\"] smudge=/tmp/smudge\n" +
		"[include] path=../evil\n" +
		"\tpath = again\n" +
		"[gpg]\n" +
		"\tprogram = /tmp/gpg\n" +
		"[protocol \"ext\"]\n" +
		"\tallow = always\n" +
		"[diff \"png\"]\n" +
		"\ttextconv = convert\n" +
		"\tcommand = convert\n" +
		"[diff]\n" +
		"\talgorithm = histogram\n" +
		"\texternal = /tmp/d\n" +
		"[remote \"origin\"]\n" +
		"\turl = ext::/bin/sh -c id\n" +
		"\tfetch = +refs/heads/*:refs/remotes/origin/*\n" +
		"[pager]\n" +
		"\tdiff = more\n"
	out, removed := NeutralizeConfig(in)
	again, removed2 := NeutralizeConfig(out)
	if again != out || len(removed2) != 0 {
		t.Fatalf("second pass changed the file or removed %v", removed2)
	}
	for _, keep := range []string{"repositoryformatversion", "algorithm = histogram", "fetch = ", "# comment kept", `[filter "x"]`, `[diff "png"]`} {
		if !strings.Contains(out, keep) {
			t.Errorf("output lost %q\n%s", keep, out)
		}
	}
	for _, drop := range []string{"fsmonitor", "pager = less", "smudge", "include", "/tmp/gpg", "allow = always", "textconv", "command = convert", "external", "ext::", "diff = more"} {
		if strings.Contains(out, drop) {
			t.Errorf("output still has %q\n%s", drop, out)
		}
	}
	for _, want := range []string{"core.fsmonitor", "core.pager", "filter.x.smudge", "gpg.program", "protocol.ext.allow", "diff.png.textconv", "diff.external", "remote.origin.url"} {
		if !contains(removed, want) {
			t.Errorf("removed %v lacks %s", removed, want)
		}
	}
}

func TestSafeArgsDropsCallerOverridesAndDoesNotEmptyDiffOrSSH(t *testing.T) {
	got := SafeArgs([]string{
		"-C", "repo",
		"-c", "core.hooksPath=/tmp/h",
		"-ccore.sshCommand=evil",
		"--config-env=diff.external=EVIL",
		"--config-env", "gpg.program=EVIL",
		"-c", "user.name=ada",
		"diff",
	})
	text := strings.Join(got, "\n")
	for _, bad := range []string{"/tmp/h", "core.sshCommand=", "diff.external=", "gpg.program="} {
		if strings.Contains(text, bad) {
			t.Errorf("SafeArgs kept %q in %q", bad, text)
		}
	}
	if !strings.Contains(text, "user.name=ada") || !strings.Contains(text, "diff") {
		t.Fatalf("SafeArgs dropped a benign argument: %q", text)
	}
	last := strings.Join(got[len(got)-2:], " ")
	if last != "-c core.hooksPath="+NoHooksDir {
		t.Fatalf("overrides are not last: %q", text)
	}
	for _, env := range [][]string{Env(), EnvHost()} {
		joined := strings.Join(env, "\n")
		if strings.Contains(joined, "diff.external") || strings.Contains(joined, "sshCommand") {
			t.Fatalf("env forces an empty diff or ssh override: %q", joined)
		}
	}
	if !strings.Contains(strings.Join(Env(), "\n"), "core.hooksPath") {
		t.Fatal("worker env has no hooksPath")
	}
	if strings.Contains(strings.Join(EnvHost(), "\n"), "hooksPath") {
		t.Fatal("host env sets hooksPath")
	}
}

func TestScrubEnvDropsConfigInjection(t *testing.T) {
	got := ScrubEnv([]string{
		"PATH=/usr/bin",
		"GIT_DIR=/workspace/repo/.git",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=core.sshCommand",
		"GIT_CONFIG_VALUE_0=evil",
		"GIT_CONFIG_PARAMETERS='core.sshCommand=evil'",
		"GIT_CONFIG_GLOBAL=/tmp/g",
		"GIT_EXEC_PATH=/tmp/helpers",
		"GIT_SSH_COMMAND=evil",
		"FOO=bar",
	})
	text := strings.Join(got, "\n")
	if !strings.Contains(text, "PATH=/usr/bin") || !strings.Contains(text, "GIT_DIR=/workspace/repo/.git") || !strings.Contains(text, "FOO=bar") {
		t.Fatalf("scrub dropped a kept variable: %q", text)
	}
	for _, bad := range []string{"GIT_CONFIG_", "GIT_EXEC_PATH", "GIT_SSH_COMMAND"} {
		if strings.Contains(text, bad) {
			t.Fatalf("scrub kept %s in %q", bad, text)
		}
	}
}

func TestDockerfilePointsPublicGitAtTheWrapper(t *testing.T) {
	b, err := os.ReadFile("../Dockerfile.worker")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{
		RealGit,
		NoHooksDir,
		"ln -sfn /usr/local/bin/artex-git /usr/lib/git-core/git",
		"ln -sfn /usr/local/bin/artex-git /usr/bin/git",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Dockerfile.worker lacks %s", want)
		}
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
