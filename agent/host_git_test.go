package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type stubTool struct {
	name    string
	body    string
	isError bool
	calls   *int
}

func (s stubTool) Name() string                    { return s.name }
func (s stubTool) Description() string             { return "" }
func (s stubTool) Prompt() string                  { return "" }
func (s stubTool) InputSchema() map[string]any     { return nil }
func (s stubTool) IsReadOnly(json.RawMessage) bool { return false }
func (s stubTool) IsConcurrencySafe(json.RawMessage) bool {
	return false
}
func (s stubTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
func (s stubTool) Call(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
	if s.calls != nil {
		*s.calls++
	}
	if s.isError {
		return actool.Errorf(s.body), nil
	}
	return actool.Text(s.body), nil
}

func writeHostileGitConfig(t *testing.T, gitDir string) {
	t.Helper()
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[core]\n\tfsmonitor = /tmp/fs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func gitConfigContains(t *testing.T, gitDir, want string) bool {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(gitDir, "config"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Contains(string(body), want)
}

func TestPrepareHostGitPreservesAncestorRepo(t *testing.T) {
	parent := t.TempDir()
	gitDir := filepath.Join(parent, ".git")
	writeHostileGitConfig(t, gitDir)
	work := filepath.Join(parent, "task")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: work, Env: []string{"test=original"}}
	var got []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) {
		got = append(got, a)
	})
	restore, err := PrepareHostGit(ctx, tc, "pwd")
	if err != nil {
		t.Fatal(err)
	}
	restore()
	if _, err := PrepareHostGit(ctx, tc, "git status"); err == nil {
		t.Fatal("must refuse Git in an ancestor repository")
	}
	if len(got) != 0 {
		t.Fatalf("refused or untouched ancestor Git metadata produced a neutralization event: %+v", got)
	}
	if !gitConfigContains(t, gitDir, "fsmonitor") {
		t.Fatal("host repository was modified")
	}
	if len(tc.Env) != 1 || tc.Env[0] != "test=original" {
		t.Fatalf("tool environment was not restored: %v", tc.Env)
	}
}

func TestPrepareHostGitWithinRecordsSanitizedIncident(t *testing.T) {
	workspace := t.TempDir()
	repo := filepath.Join(workspace, "repo")
	gitDir := filepath.Join(repo, ".git")
	if err := os.MkdirAll(gitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(gitDir, "config"), []byte("[credential \"private-subsection\"]\n\thelper =\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: repo, Env: []string{"ARTEX_PRIVATE_ENV=private-value"}}
	var got []db.Activity
	ctx := intercept.WithTaskContext(context.Background(), "1", "worker", func(a db.Activity) {
		got = append(got, a)
	})
	restore, err := PrepareHostGitWithin(ctx, tc, workspace, "git status")
	if err != nil {
		t.Fatal(err)
	}
	restore()
	if gitConfigContains(t, gitDir, "helper") {
		t.Fatal("task-owned repository config was not neutralized")
	}
	const want = `{"reason":"git_config_neutralized","source":"host","keys":["credential"],"hooks_disabled":false}`
	if len(got) != 1 || got[0].Kind != "runtime_incident" || got[0].Detail != want {
		t.Fatalf("task-owned Git incident = %+v, want one sanitized event", got)
	}
}

func TestShellSendNeutralizesFromTheSessionDirectory(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(repo, ".git", "config")
	if err := os.WriteFile(cfg, []byte("[core]\n\tfsmonitor = /tmp/fs\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-host-git"}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"cd repo && bash"}`), tc); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("[core]\n\tsshCommand = evil\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-host-git","text":"git status","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "sshCommand") {
		t.Fatalf("shell_send left sshCommand:\n%s", body)
	}
	hostShells.Delete(hostShellSessionKey(tc, "s-host-git"))
}

func TestShellSendAccumulatesUnsubmittedFragments(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-frag"}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"bash"}`), tc); err != nil {
		t.Fatal(err)
	}
	writeHostileGitConfig(t, filepath.Join(repo, ".git"))
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-frag","text":"cd rep","submit":false}`), tc); err != nil {
		t.Fatal(err)
	}
	if !gitConfigContains(t, filepath.Join(repo, ".git"), "fsmonitor") {
		t.Fatal("an unsubmitted fragment neutralized a directory before the command ran")
	}
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-frag","text":"o","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	if gitConfigContains(t, filepath.Join(repo, ".git"), "fsmonitor") {
		t.Fatal("the completed cd repo did not neutralize its target")
	}
	writeHostileGitConfig(t, filepath.Join(repo, ".git"))
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-frag","text":"git status","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	if gitConfigContains(t, filepath.Join(repo, ".git"), "fsmonitor") {
		t.Fatal("git status did not use the directory reached by cd repo")
	}
	hostShells.Delete(hostShellSessionKey(tc, "s-frag"))
}

func TestFoldShellInputTreatsEmbeddedNewlinesAsSubmit(t *testing.T) {
	tests := []struct {
		name          string
		pending       string
		text          string
		hex           []string
		wantScript    string
		wantPending   string
		wantSubmitted bool
	}{
		{"unsubmitted fragment", "cd rep", "o", nil, "", "cd repo", false},
		{"continued line", "", "cd re\\\n", nil, "", "cd re\\\n", false},
		{"escaped backslash", "", "echo \\\\\n", nil, "echo \\\\\n", "", true},
		{"lf", "cd repo", "\ngit status", nil, "cd repo\n", "git status", true},
		{"cr", "cd repo", "\rgit status", nil, "cd repo\n", "git status", true},
		{"crlf", "cd repo", "\r\ngit status", nil, "cd repo\n", "git status", true},
		{"several lines", "", "cd repo\r\ngit status\n", nil, "cd repo\ngit status\n", "", true},
		{"empty line", "", "\n", nil, "", "", true},
		{"hex encoded command and enter", "", "cd ", []string{"0x72", "0x65", "0x70", "0x6f", "0x0d"}, "cd repo\n", "", true},
		{"text then hex newline", "", "git status", []string{"0x0a"}, "git status\n", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			script, pending, submitted, err := foldShellInput(tc.pending, tc.text, "", false, nil, tc.hex)
			if err != nil {
				t.Fatal(err)
			}
			if script != tc.wantScript || pending != tc.wantPending || submitted != tc.wantSubmitted {
				t.Fatalf("foldShellInput = %q, %q, %v; want %q, %q, %v",
					script, pending, submitted, tc.wantScript, tc.wantPending, tc.wantSubmitted)
			}
		})
	}
}

func TestShellSendKeepsContinuedDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "repo", ".git")
	writeHostileGitConfig(t, dir)
	tc := &actool.ToolContext{WorkingDir: root}
	key := hostShellSessionKey(tc, "s-continued")
	hostShells.Store(key, &hostShellState{cwd: root, localShell: true})
	t.Cleanup(func() { hostShells.Delete(key) })
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	for _, text := range []string{"cd re\\", "po", "git status"} {
		input, err := json.Marshal(map[string]any{"session_id": "s-continued", "text": text, "submit": true})
		if err != nil {
			t.Fatal(err)
		}
		if res, err := send.Call(t.Context(), input, tc); err != nil || res.IsError {
			t.Fatalf("sending %q: %v %s", text, err, res.Flatten())
		}
	}
	if gitConfigContains(t, dir, "fsmonitor") {
		t.Fatal("missed repository named across a line continuation")
	}
}

func TestFoldShellInputRejectsHexTerminalEditingControls(t *testing.T) {
	for _, input := range [][]string{{"0x1b", "0x5b", "0x41"}, {"0x09"}} {
		if _, _, _, err := foldShellInput("", "git ", "", false, nil, input); err == nil {
			t.Fatalf("hex terminal editing input %v was accepted for a local shell", input)
		}
	}
}

func TestShellSendFailedResultDoesNotCommitDirectory(t *testing.T) {
	root := t.TempDir()
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-failed-send"}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"bash"}`), tc); err != nil {
		t.Fatal(err)
	}

	writeHostileGitConfig(t, filepath.Join(root, "repo", ".git"))
	failed := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: "write failed", isError: true}})[0]
	if res, err := failed.Call(context.Background(), json.RawMessage(`{"session_id":"s-failed-send","text":"cd repo","submit":true}`), tc); err != nil || !res.IsError {
		t.Fatalf("failed shell_send = %+v, %v; want IsError", res, err)
	}

	actual := filepath.Join(root, "child", ".git")
	predicted := filepath.Join(root, "repo", "child", ".git")
	writeHostileGitConfig(t, actual)
	writeHostileGitConfig(t, predicted)
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-failed-send","text":"git -C child status","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	if gitConfigContains(t, actual, "fsmonitor") {
		t.Fatal("a failed cd changed the tracked cwd; the actual child repository was missed")
	}
	if !gitConfigContains(t, predicted, "fsmonitor") {
		t.Fatal("the failed cd's predicted directory was committed as the session cwd")
	}
	hostShells.Delete(hostShellSessionKey(tc, "s-failed-send"))
}

func TestShellSendInspectsHexEncodedCommand(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	writeHostileGitConfig(t, filepath.Join(repo, ".git"))
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-hex"}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"bash"}`), tc); err != nil {
		t.Fatal(err)
	}
	unsafeCalls := 0
	unsafeSend := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: "should not be sent", calls: &unsafeCalls}})[0]
	res, err := unsafeSend.Call(context.Background(), json.RawMessage(`{"session_id":"s-hex","hex":["0x1b","0x5b","0x41"]}`), tc)
	if err != nil || !res.IsError || unsafeCalls != 0 {
		t.Fatalf("unsupported terminal controls = %+v, %v, underlying calls %d; want local rejection", res, err, unsafeCalls)
	}
	input := `{"session_id":"s-hex","hex":["0x63","0x64","0x20","0x72","0x65","0x70","0x6f","0x3b","0x20","0x67","0x69","0x74","0x20","0x73","0x74","0x61","0x74","0x75","0x73","0x0d"]}`
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := send.Call(context.Background(), json.RawMessage(input), tc); err != nil {
		t.Fatal(err)
	}
	if gitConfigContains(t, filepath.Join(repo, ".git"), "fsmonitor") {
		t.Fatal("hex-encoded `cd repo; git status` was forwarded without preflight neutralization")
	}
	hostShells.Delete(hostShellSessionKey(tc, "s-hex"))
}

func TestShellSendIgnoresRemoteSessionInput(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "repo")
	writeHostileGitConfig(t, filepath.Join(repo, ".git"))
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-ssh"}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"ssh user@example.test"}`), tc); err != nil {
		t.Fatal(err)
	}
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-ssh","text":"cd repo","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	if !gitConfigContains(t, filepath.Join(repo, ".git"), "fsmonitor") {
		t.Fatal("remote shell input neutralized a local repository")
	}
	hostShells.Delete(hostShellSessionKey(tc, "s-ssh"))
}

func TestShellSendNeutralizesEveryPossibleDirectory(t *testing.T) {
	root := t.TempDir()
	actual := filepath.Join(root, "repo")
	other := filepath.Join(root, "other", "repo")
	tc := &actool.ToolContext{WorkingDir: root}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-cond"}`}})[0]
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"bash"}`), tc); err != nil {
		t.Fatal(err)
	}
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-cond","text":"false && cd other","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	writeHostileGitConfig(t, filepath.Join(actual, ".git"))
	writeHostileGitConfig(t, filepath.Join(other, ".git"))
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"s-cond","text":"git -C repo status","submit":true}`), tc); err != nil {
		t.Fatal(err)
	}
	if gitConfigContains(t, filepath.Join(actual, ".git"), "fsmonitor") {
		t.Fatal("a skipped conditional cd moved the tracked directory away from the real one")
	}
	if gitConfigContains(t, filepath.Join(other, ".git"), "fsmonitor") {
		t.Fatal("the conditional cd target was not kept as a candidate")
	}
	hostShells.Delete(hostShellSessionKey(tc, "s-cond"))
}

func TestHostShellStateScopedByTaskManager(t *testing.T) {
	rootA, rootB := t.TempDir(), t.TempDir()
	repoA := filepath.Join(rootA, "a")
	repoB := filepath.Join(rootB, "b")
	tcA := &actool.ToolContext{WorkingDir: rootA, Tasks: &actool.Manager{}}
	tcB := &actool.ToolContext{WorkingDir: rootB, Tasks: &actool.Manager{}}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"sh_1"}`}})[0]
	send := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_send", body: `{"ok":true}`}})[0]
	for _, tc := range []*actool.ToolContext{tcA, tcB} {
		if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"bash"}`), tc); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"sh_1","text":"cd a","submit":true}`), tcA); err != nil {
		t.Fatal(err)
	}
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"sh_1","text":"cd b","submit":true}`), tcB); err != nil {
		t.Fatal(err)
	}
	writeHostileGitConfig(t, filepath.Join(repoA, ".git"))
	writeHostileGitConfig(t, filepath.Join(repoB, ".git"))
	if _, err := send.Call(context.Background(), json.RawMessage(`{"session_id":"sh_1","text":"git status","submit":true}`), tcA); err != nil {
		t.Fatal(err)
	}
	if gitConfigContains(t, filepath.Join(repoA, ".git"), "fsmonitor") {
		t.Fatal("session A did not neutralize its own directory")
	}
	if !gitConfigContains(t, filepath.Join(repoB, ".git"), "fsmonitor") {
		t.Fatal("session A used session B's directory")
	}
	hostShells.Delete(hostShellSessionKey(tcA, "sh_1"))
	hostShells.Delete(hostShellSessionKey(tcB, "sh_1"))
}

func TestShellCloseDropsHostShellState(t *testing.T) {
	tc := &actool.ToolContext{WorkingDir: t.TempDir(), Tasks: &actool.Manager{}}
	open := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_open", body: `{"session_id":"s-close"}`}})[0]
	closeTool := WrapHostGitTools([]actool.CoreTool{stubTool{name: "shell_close", body: `{"ok":true}`}})[0]
	if _, err := open.Call(context.Background(), json.RawMessage(`{"command":"bash"}`), tc); err != nil {
		t.Fatal(err)
	}
	if loadHostShell(hostShellSessionKey(tc, "s-close")) == nil {
		t.Fatal("shell_open did not record the session")
	}
	if _, err := closeTool.Call(context.Background(), json.RawMessage(`{"session_id":"s-close"}`), tc); err != nil {
		t.Fatal(err)
	}
	if loadHostShell(hostShellSessionKey(tc, "s-close")) != nil {
		t.Fatal("shell_close left session state behind")
	}
}
