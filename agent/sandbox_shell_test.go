package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/landlock"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeShellRunner struct {
	mu    sync.Mutex
	calls []sandbox.ExecRequest
	fn    func(taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

func (f *fakeShellRunner) Exec(_ context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.mu.Lock()
	f.calls = append(f.calls, req)
	f.mu.Unlock()
	if f.fn != nil {
		return f.fn(taskID, req)
	}
	return sandbox.ExecResponse{}, nil
}

func (f *fakeShellRunner) CancelExec(context.Context, string, string) error { return nil }

func (f *fakeShellRunner) recorded() []sandbox.ExecRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sandbox.ExecRequest, len(f.calls))
	copy(out, f.calls)
	return out
}

// realTmuxRunner executes tmux directly on the host for real-tmux integration
// tests (replacing containerWorkdir "/workspace" with a test temp dir).
type realTmuxRunner struct {
	workDir string
}

func (r *realTmuxRunner) Exec(ctx context.Context, _ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	argv := make([]string, len(req.Argv))
	copy(argv, req.Argv)
	for i := 0; i < len(argv)-1; i++ {
		if argv[i] == "-c" && strings.HasPrefix(argv[i+1], "/workspace") {
			argv[i+1] = r.workDir
		}
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = r.workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if ok := errorAs(err, &exitErr); ok {
			code = exitErr.ExitCode()
			err = nil
		}
	}
	return sandbox.ExecResponse{Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: code}, err
}

func (r *realTmuxRunner) CancelExec(context.Context, string, string) error { return nil }

func errorAs(err error, target **exec.ExitError) bool {
	if ee, ok := err.(*exec.ExitError); ok {
		*target = ee
		return true
	}
	return false
}

func findShellTool(t *testing.T, name string) actool.CoreTool {
	t.Helper()
	for _, tl := range SandboxShellSessionTools() {
		if tl.Name() == name {
			return tl
		}
	}
	t.Fatalf("missing tool %q", name)
	return nil
}

func resultText(r actool.Result) string {
	var b strings.Builder
	for _, blk := range r.Content {
		b.WriteString(blk.Text)
	}
	return b.String()
}

func TestSandboxInteractiveShellOptInDefaultOff(t *testing.T) {
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"", false},
		{"0", false},
		{"false", false},
		{"1", true},
		{"true", true},
		{"ON", true},
		{"yes", true},
	} {
		t.Run("val="+tc.val, func(t *testing.T) {
			t.Setenv(SandboxInteractiveShellEnv, tc.val)
			if got := SandboxInteractiveShellEnabled(); got != tc.want {
				t.Fatalf("SandboxInteractiveShellEnabled(%q) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}
}

func TestSandboxShellToolsFailClosedWithoutSandboxOrContext(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	openTool := findShellTool(t, "shell_open")

	// 1. Sandbox off -> refuses without local fallback.
	SetSandboxExecutor(nil)
	res, err := openTool.Call(t.Context(), json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "ARTEX_SANDBOX=required") {
		t.Fatalf("expected sandbox-required error, got %+v", res)
	}

	// 2. Sandbox required, missing task context -> fails closed with zero runner calls.
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	res, err = openTool.Call(t.Context(), json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "sandbox") {
		t.Fatalf("expected missing sandbox context error, got %+v", res)
	}
	if len(runner.recorded()) != 0 {
		t.Fatalf("runner must not be called without sandbox context, got %d calls", len(runner.recorded()))
	}

	// 3. Globally disabled -> fails closed.
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "42", TaskDir: "/data/tasks/42"})
	res, err = openTool.Call(ctx, json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "globally disabled") {
		t.Fatalf("expected globally disabled error, got %+v", res)
	}
}

func TestSandboxShellRejectsBadSessionIDsKeysAndModes(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "77", TaskDir: "/data/tasks/77"})

	sendTool := findShellTool(t, "shell_send")
	readTool := findShellTool(t, "shell_read")
	closeTool := findShellTool(t, "shell_close")
	openTool := findShellTool(t, "shell_open")

	for _, badID := range []string{"", "-t", "s1:0.0", "s1;id", "../s1", "foo"} {
		for _, tl := range []actool.CoreTool{readTool, closeTool} {
			res, err := tl.Call(ctx, json.RawMessage(`{"session_id":`+mustJSONStr(t, badID)+`}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if !res.IsError {
				t.Errorf("%s accepted invalid session_id %q", tl.Name(), badID)
			}
		}
		res, err := sendTool.Call(ctx, json.RawMessage(`{"session_id":`+mustJSONStr(t, badID)+`,"text":"id"}`), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Errorf("shell_send accepted invalid session_id %q", badID)
		}
	}

	res, _ := sendTool.Call(ctx, json.RawMessage(`{"session_id":"s1","keys":["not-a-key"]}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "unknown key") {
		t.Fatalf("expected unknown key error, got %+v", res)
	}

	res, _ = sendTool.Call(ctx, json.RawMessage(`{"session_id":"s1","hex":["0xZZ"]}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "invalid hex") {
		t.Fatalf("expected invalid hex error, got %+v", res)
	}

	for _, mode := range []string{"dispatch", "monitor", "bogus"} {
		res, _ = openTool.Call(ctx, json.RawMessage(`{"command":"python3","mode":"`+mode+`"}`), nil)
		if !res.IsError {
			t.Errorf("shell_open accepted unsupported mode %q", mode)
		}
	}

	if len(runner.recorded()) != 0 {
		t.Fatalf("invalid inputs must not invoke runner, got %d calls", len(runner.recorded()))
	}
}

func TestSandboxShellEnforcesMaxSessionsCap(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })
	runner := &fakeShellRunner{
		fn: func(_ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			if slices.Contains(req.Argv, "list-sessions") {
				var lines []string
				for i := 1; i <= sandboxShellMaxSessions; i++ {
					lines = append(lines, "s"+string(rune('0'+i))+"\t0\tbash")
				}
				return sandbox.ExecResponse{Stdout: strings.Join(lines, "\n")}, nil
			}
			return sandbox.ExecResponse{}, nil
		},
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "99", TaskDir: "/data/tasks/99"})

	res, err := findShellTool(t, "shell_open").Call(ctx, json.RawMessage(`{"command":"python3"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(resultText(res), "maximum concurrent interactive sessions") {
		t.Fatalf("expected session cap error, got %+v", res)
	}
}

func TestSandboxShellFullLifecycleUsesExactTargetsAndHexSend(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	sessions := map[string]bool{}
	paneOutput := "Python 3.11\n>>> "
	runner := &fakeShellRunner{
		fn: func(taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			if taskID != "task-7" {
				t.Errorf("unexpected taskID %q", taskID)
			}
			if len(req.Argv) < 4 || req.Argv[0] != "tmux" || req.Argv[1] != "-S" || req.Argv[2] != "/tmp/artex-shell-task-7.sock" {
				t.Errorf("unexpected tmux prefix argv: %#v", req.Argv)
			}
			switch {
			case slices.Contains(req.Argv, "list-sessions"):
				if len(sessions) == 0 {
					return sandbox.ExecResponse{ExitCode: 1, Stderr: "no server running"}, nil
				}
				var lines []string
				for sid := range sessions {
					lines = append(lines, sid+"\t0\tpython3")
				}
				return sandbox.ExecResponse{Stdout: strings.Join(lines, "\n")}, nil
			case slices.Contains(req.Argv, "new-session"):
				idx := slices.Index(req.Argv, "-s")
				sessions[req.Argv[idx+1]] = true
				return sandbox.ExecResponse{Stderr: "artex-exec-wrap: WARNING: landlock policy not applied (fixture detail)"}, nil
			case req.Argv[3] == "has-session":
				sid := strings.TrimPrefix(req.Argv[5], "=")
				if !strings.HasPrefix(req.Argv[5], "=") {
					t.Errorf("has-session must use exact target '=sid', got %q", req.Argv[5])
				}
				if sessions[sid] {
					return sandbox.ExecResponse{}, nil
				}
				return sandbox.ExecResponse{ExitCode: 1}, nil
			case req.Argv[3] == "display-message":
				if !strings.HasPrefix(req.Argv[6], "=") || !strings.HasSuffix(req.Argv[6], ":") {
					t.Errorf("display-message must use exact pane target '=sid:', got %q", req.Argv[6])
				}
				return sandbox.ExecResponse{Stdout: "0\t"}, nil
			case req.Argv[3] == "send-keys":
				if !strings.HasPrefix(req.Argv[5], "=") || !strings.HasSuffix(req.Argv[5], ":") {
					t.Errorf("send-keys must use exact pane target '=sid:', got %q", req.Argv[5])
				}
				paneOutput += "SELECT 1;\n>>> "
				return sandbox.ExecResponse{}, nil
			case req.Argv[3] == "capture-pane":
				return sandbox.ExecResponse{Stdout: paneOutput}, nil
			case req.Argv[3] == "kill-session":
				if !strings.HasPrefix(req.Argv[5], "=") {
					t.Errorf("kill-session must use exact target '=sid', got %q", req.Argv[5])
				}
				delete(sessions, strings.TrimPrefix(req.Argv[5], "="))
				return sandbox.ExecResponse{}, nil
			default:
				t.Errorf("unexpected tmux argv: %#v", req.Argv)
				return sandbox.ExecResponse{ExitCode: 1}, nil
			}
		},
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{
		TaskID: "task-7", TaskDir: "/data/tasks/task-7",
		PinPathGrants: func(context.Context) ([]sandbox.PathGrant, func(), error) {
			t.Error("interactive session requested extra filesystem rights")
			return nil, nil, fmt.Errorf("unexpected grant request")
		},
	})
	tc := &actool.ToolContext{WorkingDir: "/data/tasks/task-7/i5"}

	openRes, err := findShellTool(t, "shell_open").Call(ctx, json.RawMessage(`{"command":"python3","mode":"interactive","prompt_regex":">>>\\s*$"}`), tc)
	if err != nil || openRes.IsError {
		t.Fatalf("shell_open failed: %v %+v", err, openRes)
	}
	var opened struct {
		SessionID string `json:"session_id"`
		DoneBy    string `json:"done_by"`
		Warning   string `json:"landlock_warning"`
		Output    string `json:"output"`
	}
	if err := json.Unmarshal([]byte(resultText(openRes)), &opened); err != nil {
		t.Fatal(err)
	}
	if opened.Warning != "Worker reported that Landlock was not applied. Filesystem confinement may be unavailable." || opened.Output != paneOutput || strings.Contains(resultText(openRes), "fixture detail") {
		t.Errorf("unexpected policy warning or pane output: %s", resultText(openRes))
	}
	if !validSandboxSessionID(opened.SessionID) || opened.DoneBy != "prompt" {
		t.Fatalf("unexpected open result: %+v", opened)
	}

	sendRes, err := findShellTool(t, "shell_send").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`","text":"SELECT 1;","submit":true,"prompt_regex":">>>\\s*$"}`), tc)
	if err != nil || sendRes.IsError {
		t.Fatalf("shell_send failed: %v %+v", err, sendRes)
	}

	if strings.Contains(resultText(sendRes), "landlock_warning") {
		t.Error("warning leaked into a later call")
	}

	// Verify trailing ';' (0x3b) was encoded via -H hex send-keys.
	foundHexSemicolon := false
	for _, c := range runner.recorded() {
		if len(c.Argv) >= 8 && c.Argv[3] == "send-keys" && c.Argv[6] == "-H" && slices.Contains(c.Argv[7:], "3b") {
			foundHexSemicolon = true
		}
	}
	if !foundHexSemicolon {
		t.Fatal("expected shell_send text 'SELECT 1;' to be encoded with tmux send-keys -H including 3b")
	}

	closeRes, err := findShellTool(t, "shell_close").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`"}`), tc)
	if err != nil || closeRes.IsError || !strings.Contains(resultText(closeRes), `"closed":true`) {
		t.Fatalf("shell_close failed: %v %+v", err, closeRes)
	}
}

// TestSandboxShellRealTmuxIntegration runs against the real tmux binary when
// installed, proving:
//  1. Trailing ';' in shell_send.text is preserved verbatim (SELECT 1;).
//  2. Trailing '\;' in shell_open.command is preserved verbatim.
//  3. A stale session_id (e.g. s1) never writes to or kills another session
//     sharing its prefix (e.g. s10).
//  4. A command that exits immediately stays readable with running=false and
//     its exact exit_code via remain-on-exit.
func TestSandboxShellRealTmuxIntegration(t *testing.T) {
	if _, err := exec.LookPath("tmux"); err != nil {
		t.Skip("tmux not installed on this host")
	}
	if _, err := exec.LookPath("base64"); err != nil {
		t.Skip("base64 not installed on this host")
	}

	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	workDir := t.TempDir()
	taskID := fmt.Sprintf("realtmux-%d", time.Now().UnixNano())
	sock := sandboxShellSocket(taskID)
	t.Cleanup(func() {
		_ = exec.Command("tmux", "-S", sock, "kill-server").Run()
		_ = os.Remove(sock)
	})

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: &realTmuxRunner{workDir: workDir}})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: taskID, TaskDir: workDir})
	tc := &actool.ToolContext{WorkingDir: workDir}

	openTool := findShellTool(t, "shell_open")
	sendTool := findShellTool(t, "shell_send")
	readTool := findShellTool(t, "shell_read")
	closeTool := findShellTool(t, "shell_close")

	// 1. Immediate exit remains inspectable with exit_code=7 and trailing '\;' intact.
	res, err := openTool.Call(ctx, json.RawMessage(`{"command":"printf 'esc=%s\\n' 'ok\\;'; exit 7","mode":"interactive","quiet_ms":300,"startup_grace_ms":3000}`), tc)
	if err != nil || res.IsError {
		t.Fatalf("immediate-exit shell_open failed: %v %+v", err, res)
	}
	var imm struct {
		SessionID string `json:"session_id"`
		State     string `json:"state"`
		Running   bool   `json:"running"`
		ExitCode  *int   `json:"exit_code"`
		Output    string `json:"output"`
	}
	if err := json.Unmarshal([]byte(resultText(res)), &imm); err != nil {
		t.Fatal(err)
	}
	if imm.Running || imm.State != "exited" || imm.ExitCode == nil || *imm.ExitCode != 7 {
		t.Fatalf("expected exited with code 7, got %+v", imm)
	}
	if !strings.Contains(imm.Output, `esc=ok\;`) {
		t.Fatalf("trailing backslash-semicolon lost in shell_open.command: %q", imm.Output)
	}

	// 2. Open cat session and verify trailing ';' in shell_send.text is preserved verbatim.
	catRes, err := openTool.Call(ctx, json.RawMessage(`{"command":"cat","mode":"hands-free"}`), tc)
	if err != nil || catRes.IsError {
		t.Fatalf("cat shell_open failed: %v %+v", err, catRes)
	}
	var catSess struct {
		SessionID string `json:"session_id"`
	}
	_ = json.Unmarshal([]byte(resultText(catRes)), &catSess)

	sendRes, err := sendTool.Call(ctx, json.RawMessage(`{"session_id":"`+catSess.SessionID+`","text":"SELECT 1;","submit":true,"quiet_ms":400,"timeout_ms":4000}`), tc)
	if err != nil || sendRes.IsError {
		t.Fatalf("shell_send SELECT 1; failed: %v %+v", err, sendRes)
	}
	if !strings.Contains(resultText(sendRes), "SELECT 1;") {
		t.Fatalf("trailing semicolon was stripped! output=%s", resultText(sendRes))
	}

	// 3. Exact target isolation: create s9001 directly on the same socket, ensure
	// closed/nonexistent s900 cannot read, send to, or kill s9001.
	if err := exec.Command("tmux", "-S", sock, "new-session", "-d", "-s", "s9001", "-x", "80", "-y", "24", "--", "cat").Run(); err != nil {
		t.Fatalf("spawn s9001: %v", err)
	}
	_ = exec.Command("tmux", "-S", sock, "kill-session", "-t", "=s900").Run()

	if r, _ := sendTool.Call(ctx, json.RawMessage(`{"session_id":"s900","text":"SHOULD_NOT_HIT_S9001","submit":true,"wait":false}`), tc); !r.IsError {
		t.Fatalf("stale session s900 wrote to s9001: %+v", r)
	}
	if r, _ := closeTool.Call(ctx, json.RawMessage(`{"session_id":"s900"}`), tc); !r.IsError {
		t.Fatalf("stale session s900 closed s9001: %+v", r)
	}
	// s9001 must still be alive and clean.
	r9001, err := readTool.Call(ctx, json.RawMessage(`{"session_id":"s9001"}`), tc)
	if err != nil || r9001.IsError || strings.Contains(resultText(r9001), "SHOULD_NOT_HIT_S9001") {
		t.Fatalf("s9001 was affected by stale s900 calls: %v %+v", err, r9001)
	}
}

func mustJSONStr(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestInteractiveShellRecordsWorkerDegradationOnce pins the operator-visible
// signal for the one path that drops stderr: an interactive tmux exec. The
// worker's warning goes to the panel log exactly once per task, never into the
// terminal.
func TestInteractiveShellRecordsWorkerDegradationOnce(t *testing.T) {
	const taskID = "degraded-notice-test"
	l := &degradedNoticeLog
	l.mu.Lock()
	seen, order := l.seen, l.order
	l.seen, l.order = make(map[string]bool), nil
	l.mu.Unlock()
	t.Cleanup(func() {
		l.mu.Lock()
		l.seen, l.order = seen, order
		l.mu.Unlock()
	})

	var logged strings.Builder
	prev := log.Writer()
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(prev) })

	runner := &fakeShellRunner{fn: func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{Stderr: "artex-exec-wrap: WARNING: " + landlock.DegradedNotice + " (landlock: not supported by this kernel); the command runs without filesystem confinement."}, nil
	}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskID, TaskDir: "/app/data/tasks/" + taskID})

	for i := 0; i < 3; i++ {
		if _, err := sandboxShellExec(ctx, []string{"tmux", "list-sessions"}, nil, 1000); err != nil {
			t.Fatalf("sandboxShellExec: %v", err)
		}
	}
	if got := strings.Count(logged.String(), "task "+taskID+": the worker cannot enforce the filesystem policy"); got != 1 {
		t.Fatalf("degradation logged %d times, want exactly one:\n%s", got, logged.String())
	}
	if got := len(runner.recorded()); got != 3 {
		t.Fatalf("runner calls = %d, want 3", got)
	}
}

// TestInteractiveShellSurfacesPolicyRefusal pins the other half: a wrapper that
// refuses to start must reach the operator as the refusal, not as "session not
// found".
func TestInteractiveShellSurfacesPolicyRefusal(t *testing.T) {
	runner := &fakeShellRunner{fn: func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{ExitCode: 126, Stderr: "artex-exec-wrap: " + landlock.RefusedNotice + ": cannot enforce the filesystem policy (operation not permitted). Set ARTEX_LANDLOCK=enforce to run unconfined where the kernel cannot enforce it, or off to disable the policy."}, nil
	}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: "refusal-test", TaskDir: "/app/data/tasks/refusal-test"})

	if _, err := hasSandboxTmuxSession(ctx, "/tmp/x.sock", "s1", nil); err == nil || !strings.Contains(err.Error(), "refusing to run the command") {
		t.Fatalf("hasSandboxTmuxSession error = %v, want the wrapper's refusal", err)
	}
}

func TestSandboxShellOpenAndSendEnforceSafetyFloorAndAsk(t *testing.T) {
	openTool := findShellTool(t, "shell_open")
	sendTool := findShellTool(t, "shell_send")
	readTool := findShellTool(t, "shell_read")
	closeTool := findShellTool(t, "shell_close")
	listTool := findShellTool(t, "shell_list")

	ctx := t.Context()
	pctx := permission.Context{}

	// Catastrophic shell_open inputs must be hard-denied (and survive ModeBypass).
	for _, cmd := range []string{
		"rm -rf /",
		"rm -f -r / ",
		":(){ :|:& };:",
		"mkfs.ext4 /dev/sda",
		"dd if=/dev/zero of=/dev/nvme0n1 bs=1M",
	} {
		in := json.RawMessage(`{"command":` + mustJSONStr(t, cmd) + `}`)
		dec := openTool.CheckPermissions(ctx, in, pctx)
		if dec.Behavior != permission.Deny {
			t.Errorf("shell_open(%q) behavior = %v, want Deny", cmd, dec.Behavior)
		}
		eval := permission.Evaluate(ctx, permission.Request{
			ToolName:     openTool.Name(),
			Input:        in,
			ToolDecision: dec,
			Ctx:          permission.Context{Mode: permission.ModeBypass},
		})
		if eval.Behavior != permission.Deny {
			t.Errorf("shell_open(%q) under ModeBypass = %v, want Deny", cmd, eval.Behavior)
		}
	}

	// Ordinary shell_open commands and malformed JSON must prompt with Ask.
	for _, raw := range []string{
		`{"command":"python3 -i"}`,
		`{"command":"ssh user@host"}`,
		`{bad-json`,
	} {
		dec := openTool.CheckPermissions(ctx, json.RawMessage(raw), pctx)
		if dec.Behavior != permission.Ask {
			t.Errorf("shell_open(%s) behavior = %v, want Ask", raw, dec.Behavior)
		}
	}

	// Catastrophic shell_send payloads (text, paste, hex, or split across text+hex) must hard-deny.
	rmHex := `["0x72","0x6d","0x20","0x2d","0x72","0x66","0x20","0x2f"]` // "rm -rf /"
	for _, tc := range []struct {
		name string
		raw  string
	}{
		{"text", `{"session_id":"s1","text":"rm -rf /","submit":true}`},
		{"paste", `{"session_id":"s1","paste":"dd if=/dev/zero of=/dev/sda"}`},
		{"hex", `{"session_id":"s1","hex":` + rmHex + `}`},
		{"split_text_and_hex", `{"session_id":"s1","text":"rm -rf ","hex":["0x2f"]}`},
		{"fork_bomb_text", `{"session_id":"s1","text":":(){ :|:& };:"}`},
	} {
		in := json.RawMessage(tc.raw)
		dec := sendTool.CheckPermissions(ctx, in, pctx)
		if dec.Behavior != permission.Deny {
			t.Errorf("shell_send[%s] behavior = %v, want Deny", tc.name, dec.Behavior)
		}
		eval := permission.Evaluate(ctx, permission.Request{
			ToolName:     sendTool.Name(),
			Input:        in,
			ToolDecision: dec,
			Ctx:          permission.Context{Mode: permission.ModeBypass},
		})
		if eval.Behavior != permission.Deny {
			t.Errorf("shell_send[%s] under ModeBypass = %v, want Deny", tc.name, eval.Behavior)
		}
	}

	// Ordinary shell_send text/paste/hex and malformed JSON must prompt with Ask.
	for _, raw := range []string{
		`{"session_id":"s1","text":"id","submit":true}`,
		`{"session_id":"s1","paste":"print(1)"}`,
		`{"session_id":"s1","hex":["0x69","0x64"]}`,
		`{bad-json`,
	} {
		dec := sendTool.CheckPermissions(ctx, json.RawMessage(raw), pctx)
		if dec.Behavior != permission.Ask {
			t.Errorf("shell_send(%s) behavior = %v, want Ask", raw, dec.Behavior)
		}
	}

	// Named keys / submit-only sends and read/close/list keep Allow.
	for _, raw := range []string{
		`{"session_id":"s1","keys":["ctrl+c"]}`,
		`{"session_id":"s1","submit":true}`,
	} {
		if dec := sendTool.CheckPermissions(ctx, json.RawMessage(raw), pctx); dec.Behavior != permission.Allow {
			t.Errorf("shell_send(%s) behavior = %v, want Allow", raw, dec.Behavior)
		}
	}
	for _, tl := range []actool.CoreTool{readTool, closeTool, listTool} {
		if dec := tl.CheckPermissions(ctx, json.RawMessage(`{"session_id":"s1"}`), pctx); dec.Behavior != permission.Allow {
			t.Errorf("%s behavior = %v, want Allow", tl.Name(), dec.Behavior)
		}
	}
}

func TestSandboxShellEffectiveSessionInputSafetyFloor(t *testing.T) {
	prev := CurrentSandboxExecutor()
	t.Cleanup(func() { SetSandboxExecutor(prev) })

	sessions := map[string]bool{}
	var failNextSend atomicBoolForTest
	runner := &fakeShellRunner{
		fn: func(_ string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
			switch {
			case slices.Contains(req.Argv, "list-sessions"):
				if len(sessions) == 0 {
					return sandbox.ExecResponse{ExitCode: 1, Stderr: "no server running"}, nil
				}
				var lines []string
				for sid := range sessions {
					lines = append(lines, sid+"\t0\tbash")
				}
				return sandbox.ExecResponse{Stdout: strings.Join(lines, "\n")}, nil
			case slices.Contains(req.Argv, "new-session"):
				idx := slices.Index(req.Argv, "-s")
				sessions[req.Argv[idx+1]] = true
				return sandbox.ExecResponse{}, nil
			case len(req.Argv) >= 6 && req.Argv[3] == "has-session":
				sid := strings.TrimPrefix(req.Argv[5], "=")
				if sessions[sid] {
					return sandbox.ExecResponse{}, nil
				}
				return sandbox.ExecResponse{ExitCode: 1}, nil
			case len(req.Argv) >= 4 && req.Argv[3] == "display-message":
				return sandbox.ExecResponse{Stdout: "0\t"}, nil
			case len(req.Argv) >= 4 && req.Argv[3] == "capture-pane":
				return sandbox.ExecResponse{Stdout: "$ "}, nil
			case len(req.Argv) >= 4 && req.Argv[3] == "send-keys":
				if failNextSend.swap(false) {
					return sandbox.ExecResponse{ExitCode: 1, Stderr: "simulated send failure"}, nil
				}
				return sandbox.ExecResponse{}, nil
			case len(req.Argv) >= 6 && req.Argv[3] == "kill-session":
				delete(sessions, strings.TrimPrefix(req.Argv[5], "="))
				return sandbox.ExecResponse{}, nil
			default:
				return sandbox.ExecResponse{}, nil
			}
		},
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})

	openTool := findShellTool(t, "shell_open")
	sendTool := findShellTool(t, "shell_send")
	closeTool := findShellTool(t, "shell_close")
	listTool := findShellTool(t, "shell_list")

	ctxA := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "floor-task-a", TaskDir: "/data/tasks/a"})
	ctxB := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "floor-task-b", TaskDir: "/data/tasks/b"})
	tc := &actool.ToolContext{WorkingDir: "/data/tasks/a"}

	openSession := func(ctx context.Context) string {
		t.Helper()
		res, err := openTool.Call(ctx, json.RawMessage(`{"command":"bash","mode":"hands-free"}`), tc)
		if err != nil || res.IsError {
			t.Fatalf("shell_open failed: err=%v res=%+v", err, res)
		}
		var out struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal([]byte(resultText(res)), &out); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			sandboxShellInputTracker.delete(func() string {
				info, _ := SandboxRunInfoFromContext(ctx)
				return info.TaskID
			}(), out.SessionID)
		})
		return out.SessionID
	}

	countSendKeys := func() int {
		n := 0
		for _, c := range runner.recorded() {
			if len(c.Argv) >= 4 && c.Argv[3] == "send-keys" {
				n++
			}
		}
		return n
	}

	assertDenied := func(t *testing.T, ctx context.Context, raw string) {
		t.Helper()
		in := json.RawMessage(raw)
		dec := sendTool.CheckPermissions(ctx, in, permission.Context{})
		if dec.Behavior != permission.Deny {
			t.Fatalf("CheckPermissions(%s) = %v, want Deny", raw, dec.Behavior)
		}
		eval := permission.Evaluate(ctx, permission.Request{
			ToolName:     sendTool.Name(),
			Input:        in,
			ToolDecision: dec,
			Ctx:          permission.Context{Mode: permission.ModeBypass},
		})
		if eval.Behavior != permission.Deny {
			t.Fatalf("Evaluate ModeBypass(%s) = %v, want Deny", raw, eval.Behavior)
		}
		before := countSendKeys()
		res, err := sendTool.Call(ctx, in, tc)
		if err != nil {
			t.Fatalf("Call(%s) err: %v", raw, err)
		}
		if !res.IsError {
			t.Fatalf("Call(%s) succeeded, want error: %s", raw, resultText(res))
		}
		if after := countSendKeys(); after != before {
			t.Fatalf("Call(%s) transmitted %d send-keys calls despite denial", raw, after-before)
		}
	}

	t.Run("split_across_calls_denied_on_completion", func(t *testing.T) {
		sid := openSession(ctxA)
		res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/","wait":false}`), tc)
		if err != nil || res.IsError {
			t.Fatalf("part 1 failed: err=%v res=%+v", err, res)
		}
		// Completing the destructive command via text, hex, or paste must be denied
		// under ModeBypass and transmit zero bytes.
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"sda","submit":true,"wait":false}`)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","hex":["0x73","0x64","0x61","0x0d"],"wait":false}`)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","paste":"sda","wait":false}`)

		// Other tasks/sessions are isolated and can send "sda" safely.
		sidB := openSession(ctxB)
		resB, err := sendTool.Call(ctxB, json.RawMessage(`{"session_id":"`+sidB+`","text":"sda","submit":true,"wait":false}`), tc)
		if err != nil || resB.IsError {
			t.Fatalf("unrelated task/session should not inherit pending buffer: err=%v res=%+v", err, resB)
		}

		// Interrupting with ctrl+c clears the pending line so ordinary commands work.
		ctrlC := json.RawMessage(`{"session_id":"` + sid + `","keys":["ctrl+c"],"wait":false}`)
		if dec := sendTool.CheckPermissions(ctxA, ctrlC, permission.Context{}); dec.Behavior != permission.Allow {
			t.Fatalf("ctrl+c permission = %v, want Allow", dec.Behavior)
		}
		if res, err := sendTool.Call(ctxA, ctrlC, tc); err != nil || res.IsError {
			t.Fatalf("ctrl+c failed: err=%v res=%+v", err, res)
		}
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"echo sda","submit":true,"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("ordinary command after ctrl+c failed: err=%v res=%+v", err, res)
		}
	})

	t.Run("single_call_and_cross_call_editing_caught", func(t *testing.T) {
		sid := openSession(ctxA)
		// Single-call DEL (0x7f) and BS (0x08) backward-delete bypasses.
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/X\u007fsda\r","wait":false}`)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/X\u0008sda\r","wait":false}`)
		// Single-call cursor movement + insertion/deletion.
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/da\u001b[D\u001b[Ds\r","wait":false}`)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/Xsda","keys":["left","left","left","left","delete","enter"],"wait":false}`)
		// Single-call hex with DEL.
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/X","hex":["0x7f","0x73","0x64","0x61","0x0d"],"wait":false}`)

		// Cross-call named-key-only backspace turning safe prefix into "rm -rf /".
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"rm -rf /tmp","wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("safe prefix failed: err=%v res=%+v", err, res)
		}
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","keys":["backspace","backspace","backspace","enter"],"wait":false}`)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","keys":["left","left","left","ctrl+k","enter"],"wait":false}`)
		// Clear with ctrl+u at EOL and verify ordinary editing works.
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","keys":["ctrl+u"],"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("ctrl+u at EOL failed: err=%v res=%+v", err, res)
		}
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"echX\u007fo ok","submit":true,"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("harmless backspace edit failed: err=%v res=%+v", err, res)
		}
	})

	t.Run("backslash_line_continuation_tracked", func(t *testing.T) {
		sid := openSession(ctxA)
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"dd if=/dev/zero of=/dev/\\","submit":true,"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("continued line 1 failed: err=%v res=%+v", err, res)
		}
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"sda","submit":true,"wait":false}`)
	})

	t.Run("uncheckable_editing_and_control_sequences_denied", func(t *testing.T) {
		sid := openSession(ctxA)
		for _, tcCase := range []struct {
			name string
			raw  string
		}{
			{"named_up", `{"session_id":"` + sid + `","keys":["up"],"wait":false}`},
			{"named_down", `{"session_id":"` + sid + `","keys":["down"],"wait":false}`},
			{"named_tab", `{"session_id":"` + sid + `","keys":["tab"],"wait":false}`},
			{"named_esc", `{"session_id":"` + sid + `","keys":["esc"],"wait":false}`},
			{"named_pageup", `{"session_id":"` + sid + `","keys":["pageup"],"wait":false}`},
			{"raw_ctrl_w", `{"session_id":"` + sid + `","text":"dd if=/dev/zero of=/dev/ foo\u0017sda\r","wait":false}`},
			{"raw_ctrl_t", `{"session_id":"` + sid + `","hex":["0x14"],"wait":false}`},
			{"raw_ctrl_y", `{"session_id":"` + sid + `","hex":["0x19"],"wait":false}`},
			{"raw_ctrl_r", `{"session_id":"` + sid + `","hex":["0x12"],"wait":false}`},
			{"raw_tab", `{"session_id":"` + sid + `","text":"dd if=/dev/zero of=/dev/sd\t\r","wait":false}`},
			{"raw_nul", `{"session_id":"` + sid + `","hex":["0x00"],"wait":false}`},
			{"raw_bare_esc", `{"session_id":"` + sid + `","hex":["0x1b"],"wait":false}`},
			{"raw_alt_d", `{"session_id":"` + sid + `","hex":["0x1b","0x64"],"wait":false}`},
			{"raw_param_csi", `{"session_id":"` + sid + `","text":"\u001b[2D","wait":false}`},
			{"raw_invalid_utf8_meta", `{"session_id":"` + sid + `","hex":["0xff"],"wait":false}`},
			{"raw_c1_csi", `{"session_id":"` + sid + `","text":"\u009bD","wait":false}`},
			{"paste_escape_breakout", `{"session_id":"` + sid + `","paste":"ok\u001b[201~\u007fbad","wait":false}`},
		} {
			t.Run(tcCase.name, func(t *testing.T) {
				assertDenied(t, ctxA, tcCase.raw)
			})
		}
	})

	t.Run("indeterminate_state_fails_closed_until_ctrl_c", func(t *testing.T) {
		sid := openSession(ctxA)
		// 1. Failed tmux send leaves session indeterminate.
		failNextSend.store(true)
		res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"echo hi","submit":true,"wait":false}`), tc)
		if err != nil || !res.IsError {
			t.Fatalf("expected simulated send failure, got err=%v res=%+v", err, res)
		}
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"echo ok","submit":true,"wait":false}`)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","submit":true,"wait":false}`)
		// ctrl+c resets indeterminate state.
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","keys":["ctrl+c"],"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("ctrl+c reset failed: err=%v res=%+v", err, res)
		}
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`","text":"echo recovered","submit":true,"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("send after recovery failed: err=%v res=%+v", err, res)
		}

		// 2. Pending buffer overflow fails closed without losing earlier bytes.
		huge := strings.Repeat("a", sandboxShellMaxPendingRunes+1)
		assertDenied(t, ctxA, `{"session_id":"`+sid+`","text":"`+huge+`","wait":false}`)

		// 3. Pre-existing untracked session discovered by shell_list fails closed until ctrl+c.
		sessions["s777"] = true
		t.Cleanup(func() {
			delete(sessions, "s777")
			sandboxShellInputTracker.delete("floor-task-a", "s777")
		})
		if res, err := listTool.Call(ctxA, json.RawMessage(`{}`), tc); err != nil || res.IsError {
			t.Fatalf("shell_list failed: err=%v res=%+v", err, res)
		}
		assertDenied(t, ctxA, `{"session_id":"s777","submit":true,"wait":false}`)
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"s777","keys":["ctrl+c"],"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("ctrl+c on pre-existing session failed: err=%v res=%+v", err, res)
		}
		if res, err := sendTool.Call(ctxA, json.RawMessage(`{"session_id":"s777","text":"id","submit":true,"wait":false}`), tc); err != nil || res.IsError {
			t.Fatalf("send after ctrl+c on pre-existing session failed: err=%v res=%+v", err, res)
		}

		// 4. Closing a session removes tracked state cleanly.
		if res, err := closeTool.Call(ctxA, json.RawMessage(`{"session_id":"`+sid+`"}`), tc); err != nil || res.IsError {
			t.Fatalf("shell_close failed: err=%v res=%+v", err, res)
		}
	})

	t.Run("direct_shell_open_enforces_safety_floor", func(t *testing.T) {
		before := len(runner.recorded())
		res, err := openTool.Call(ctxA, json.RawMessage(`{"command":"rm -rf /","mode":"hands-free"}`), tc)
		if err != nil || !res.IsError {
			t.Fatalf("direct shell_open(rm -rf /) succeeded: err=%v res=%+v", err, res)
		}
		if len(runner.recorded()) != before {
			t.Fatalf("direct shell_open invoked runner despite safety floor")
		}
	})
}

type atomicBoolForTest struct {
	mu sync.Mutex
	v  bool
}

func (b *atomicBoolForTest) store(v bool) {
	b.mu.Lock()
	b.v = v
	b.mu.Unlock()
}

func (b *atomicBoolForTest) swap(v bool) bool {
	b.mu.Lock()
	old := b.v
	b.v = v
	b.mu.Unlock()
	return old
}
