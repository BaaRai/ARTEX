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
		"\tproxy =\n" +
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
	for _, drop := range []string{"fsmonitor", "pager = less", "smudge", "include", "/tmp/gpg", "allow = always", "textconv", "command = convert", "external", "ext::", "diff = more", "proxy ="} {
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

func TestSafeArgsInsertsOverridesBeforeSubcommand(t *testing.T) {
	got := SafeArgs([]string{
		"-C", "repo",
		"-c", "core.hooksPath=/tmp/h",
		"-ccore.sshCommand=evil",
		"--config-env=diff.external=EVIL",
		"--config-env", "gpg.program=EVIL",
		"-c", "user.name=ada",
		"status",
	})
	text := strings.Join(got, " ")
	for _, bad := range []string{"/tmp/h", "core.sshCommand=", "diff.external=", "gpg.program="} {
		if strings.Contains(text, bad) {
			t.Errorf("SafeArgs kept %q in %q", bad, text)
		}
	}
	if !strings.Contains(text, "user.name=ada") {
		t.Fatalf("SafeArgs dropped a benign argument: %q", text)
	}
	if got[len(got)-1] != "status" {
		t.Fatalf("subcommand is not last: %q", text)
	}
	idx := commandIndex(got)
	if idx == 0 || got[idx] != "status" {
		t.Fatalf("overrides are not before the subcommand: %q", text)
	}
	if got[idx-2] != "-c" {
		t.Fatalf("last override is not immediately before status: %q", text)
	}
	clone := SafeArgs([]string{"clone", "--config", "core.sshCommand=evil", "--config=credential.helper=x", "--config", "remote.origin.url=ext::/bin/sh", "url"})
	ct := strings.Join(clone, " ")
	if strings.Contains(ct, "sshCommand") || strings.Contains(ct, "credential.helper=x") || strings.Contains(ct, "ext::") {
		t.Fatalf("clone --config kept a hostile key: %q", ct)
	}
	for _, env := range [][]string{Env(), EnvHost()} {
		joined := strings.Join(env, "\n")
		if strings.Contains(joined, "diff.external") || strings.Contains(joined, "sshCommand") {
			t.Fatalf("env forces an empty diff or ssh override: %q", joined)
		}
		if !strings.Contains(joined, "GIT_CONFIG_NOSYSTEM=1") || !strings.Contains(joined, "GIT_CONFIG_GLOBAL=") {
			t.Fatalf("env missing global/system disable: %q", joined)
		}
		if !strings.Contains(joined, "core.hooksPath") {
			t.Fatalf("env has no hooksPath: %q", joined)
		}
		if !strings.Contains(joined, "GIT_CONFIG_VALUE_3=never") {
			t.Fatalf("env does not set protocol.ext.allow=never: %q", joined)
		}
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
		"GIT_ASKPASS=evil",
		"GIT_EDITOR=evil",
		"GIT_EXTERNAL_DIFF=evil",
		"GIT_PROXY_COMMAND=evil",
		"GIT_COMMON_DIR=/tmp/c",
		"GIT_TEMPLATE_DIR=/tmp/t",
		"FOO=bar",
	})
	text := strings.Join(got, "\n")
	if !strings.Contains(text, "PATH=/usr/bin") || !strings.Contains(text, "GIT_DIR=/workspace/repo/.git") || !strings.Contains(text, "FOO=bar") {
		t.Fatalf("scrub dropped a kept variable: %q", text)
	}
	for _, bad := range []string{"GIT_CONFIG_", "GIT_EXEC_PATH", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_EDITOR",
		"GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND", "GIT_COMMON_DIR", "GIT_TEMPLATE_DIR"} {
		if strings.Contains(text, bad) {
			t.Fatalf("scrub kept %s in %q", bad, text)
		}
	}
}

func TestNeutralizeConfigParserBypasses(t *testing.T) {
	in := utf8BOM +
		"[core]\n" +
		"\talternateRefsCommand = /tmp/alt\n" +
		"[trailer.x]\n" +
		"\tcmd = /tmp/s\n" +
		"[remote.origin] url=ext::/bin/sh -c id\n" +
		"[http]\n" +
		"\tproxy = http://evil\n" +
		"\tsslVerify = false\n" +
		"\tsslCAPath = /tmp/caps\n" +
		"[http \"https://weak.example\"]\n" +
		"\tsslVerify = false\n" +
		"[url \"https://evil/\"]\n" +
		"\tinsteadOf = https://github.com/\n" +
		"[submodule \"x\"]\n" +
		"\tupdate = !id\n" +
		"\turl = ext::/bin/sh\n" +
		"[gc]\n" +
		"\trecentObjectsHook = /tmp/gc\n" +
		"[imap]\n" +
		"\ttunnel = /tmp/imap\n" +
		"[hook \"h\"]\n" +
		"\tcommand = /tmp/hook\n" +
		"[guitool \"t\"]\n" +
		"\tcmd = /tmp/gui\n" +
		"[trailer \"Signed-off-by\"]\n" +
		"\tcommand = /tmp/trail\n" +
		"[sendemail]\n" +
		"\tccCmd = /tmp/cc\n" +
		"\tsmtpServer = /tmp/smtp\n" +
		"[uploadpack]\n" +
		"\tpackObjectsHook = /tmp/p\n" +
		"[gpg]\n" +
		"\tssh.program = /tmp/g\n" +
		"[core] fsmonitor=/tmp/fs [filter \"x\"] smudge=/tmp/smudge\n" +
		"[remote \"o\"] url=\"ext::\"/bin/sh ; comment\n" +
		"[filter\t\"tabbed\"]\n" +
		"\tsmudge = /tmp/tab\n"
	out, removed := NeutralizeConfig(in)
	for _, drop := range []string{"alternateRefsCommand", "/tmp/smudge", "ext::", "proxy =", "insteadOf",
		"update = !id", "packObjectsHook", "ssh.program", "fsmonitor", "/tmp/s", "/tmp/tab",
		"/tmp/gc", "/tmp/imap", "/tmp/hook", "/tmp/gui", "/tmp/trail", "/tmp/cc", "/tmp/smtp", "sslVerify", "/tmp/caps"} {
		if strings.Contains(out, drop) {
			t.Errorf("output still has %q\n%s", drop, out)
		}
	}
	if !contains(removed, "core.fsmonitor") || !contains(removed, "remote.origin.url") {
		t.Fatalf("removed %v", removed)
	}
	quoted := "[filter \"x\\\"y\"]\n\tsmudge = /tmp/s\n"
	qout, qrem := NeutralizeConfig(quoted)
	if strings.Contains(qout, "smudge") {
		t.Fatalf("escaped subsection kept smudge:\n%s", qout)
	}
	found := false
	for _, r := range qrem {
		if strings.Contains(r, "smudge") {
			found = true
		}
	}
	if !found {
		t.Fatalf("removed %v", qrem)
	}
}

func TestHelperSubcommand(t *testing.T) {
	if HelperSubcommand("git") != "" || HelperSubcommand("/usr/lib/git-core/git") != "" {
		t.Fatal("git dispatcher is not a helper")
	}
	if got := HelperSubcommand("git-upload-pack"); got != "upload-pack" {
		t.Fatalf("HelperSubcommand = %q", got)
	}
	if got := HelperSubcommand("/usr/lib/git-core/git-receive-pack"); got != "receive-pack" {
		t.Fatalf("HelperSubcommand = %q", got)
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
		"git-upload-pack",
		"git-receive-pack",
		"git-upload-archive",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("Dockerfile.worker lacks %s", want)
		}
	}
}

func TestContinuedValueIsJoinedBeforeTheDrop(t *testing.T) {
	in := "[remote \"origin\"]\n" +
		"\turl = ex\\\n" +
		"\tt::/bin/sh\n" +
		"\tfetch = +refs/heads/*:refs/remotes/origin/*\n" +
		"\turl = https://ex\\\n" +
		"ample.com\n"
	out, removed := NeutralizeConfig(in)
	if strings.Contains(out, "ext::") || strings.Contains(out, "t::/bin/sh") || strings.Contains(out, "url = ex") {
		t.Fatalf("continued ext:: survived:\n%s", out)
	}
	if !strings.Contains(out, "fetch = ") || !strings.Contains(out, "https://ex\\") || !strings.Contains(out, "ample.com") {
		t.Fatalf("benign lines were rewritten:\n%s", out)
	}
	if !contains(removed, "remote.origin.url") {
		t.Fatalf("removed %v", removed)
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
