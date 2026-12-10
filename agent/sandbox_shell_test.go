package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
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

func (f *fakeShellRunner) recorded() []sandbox.ExecRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]sandbox.ExecRequest, len(f.calls))
	copy(out, f.calls)
	return out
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

	// Unknown key rejected before touching runner.
	res, _ := sendTool.Call(ctx, json.RawMessage(`{"session_id":"s1","keys":["not-a-key"]}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "unknown key") {
		t.Fatalf("expected unknown key error, got %+v", res)
	}

	// Bad hex rejected before touching runner.
	res, _ = sendTool.Call(ctx, json.RawMessage(`{"session_id":"s1","hex":["0xZZ"]}`), nil)
	if !res.IsError || !strings.Contains(resultText(res), "invalid hex") {
		t.Fatalf("expected invalid hex error, got %+v", res)
	}

	// Unsupported background modes rejected cleanly.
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

func TestSandboxShellFullLifecycleUsesTmuxArgvAndLiteralSend(t *testing.T) {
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
			sub := req.Argv[3]
			switch sub {
			case "list-sessions":
				if len(sessions) == 0 {
					return sandbox.ExecResponse{ExitCode: 1, Stderr: "no server running on /tmp/artex-shell-task-7.sock"}, nil
				}
				var lines []string
				for sid := range sessions {
					lines = append(lines, sid+"\t0\tpython3")
				}
				return sandbox.ExecResponse{Stdout: strings.Join(lines, "\n")}, nil
			case "new-session":
				sid := req.Argv[6]
				sessions[sid] = true
				return sandbox.ExecResponse{}, nil
			case "set-option":
				return sandbox.ExecResponse{}, nil
			case "display-message":
				return sandbox.ExecResponse{Stdout: "0\t"}, nil
			case "send-keys":
				paneOutput += "print(2+2)\n4\n>>> "
				return sandbox.ExecResponse{}, nil
			case "capture-pane":
				return sandbox.ExecResponse{Stdout: paneOutput}, nil
			case "kill-session":
				sid := req.Argv[5]
				delete(sessions, sid)
				return sandbox.ExecResponse{}, nil
			default:
				t.Errorf("unexpected tmux subcommand %q", sub)
				return sandbox.ExecResponse{ExitCode: 1}, nil
			}
		},
	}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	ctx := WithSandboxRunInfo(t.Context(), SandboxRunInfo{TaskID: "task-7", TaskDir: "/data/tasks/task-7"})
	tc := &actool.ToolContext{WorkingDir: "/data/tasks/task-7/i5"}

	// 1. Open interactive session with prompt_regex.
	openRes, err := findShellTool(t, "shell_open").Call(ctx, json.RawMessage(`{"command":"python3","mode":"interactive","prompt_regex":">>>\\s*$"}`), tc)
	if err != nil || openRes.IsError {
		t.Fatalf("shell_open failed: %v %+v", err, openRes)
	}
	var opened struct {
		SessionID string `json:"session_id"`
		DoneBy    string `json:"done_by"`
		Output    string `json:"output"`
		Running   bool   `json:"running"`
	}
	if err := json.Unmarshal([]byte(resultText(openRes)), &opened); err != nil {
		t.Fatal(err)
	}
	if !validSandboxSessionID(opened.SessionID) || opened.DoneBy != "prompt" || !opened.Running {
		t.Fatalf("unexpected open result: %+v", opened)
	}

	// 2. Send literal text + Enter + Ctrl+L + hex byte.
	sendRes, err := findShellTool(t, "shell_send").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`","text":"print(2+2)","submit":true,"keys":["ctrl+l"],"hex":["0x0a"],"prompt_regex":">>>\\s*$"}`), tc)
	if err != nil || sendRes.IsError {
		t.Fatalf("shell_send failed: %v %+v", err, sendRes)
	}
	if !strings.Contains(resultText(sendRes), "4") {
		t.Fatalf("expected output to contain 4, got %s", resultText(sendRes))
	}

	// Verify literal -l -- flag was used for text (prevents tmux key-name injection).
	foundLiteral := false
	for _, c := range runner.recorded() {
		if len(c.Argv) >= 9 && c.Argv[3] == "send-keys" && c.Argv[6] == "-l" && c.Argv[7] == "--" && c.Argv[8] == "print(2+2)" {
			foundLiteral = true
		}
		if len(c.Argv) >= 4 && c.Argv[3] == "new-session" && c.Workdir != "/workspace/i5" {
			t.Errorf("new-session workdir = %q, want /workspace/i5", c.Workdir)
		}
	}
	if !foundLiteral {
		t.Fatal("expected tmux send-keys -l -- print(2+2) invocation")
	}

	// 3. List sessions.
	listRes, err := findShellTool(t, "shell_list").Call(ctx, json.RawMessage(`{}`), tc)
	if err != nil || listRes.IsError || !strings.Contains(resultText(listRes), opened.SessionID) {
		t.Fatalf("shell_list unexpected: %v %+v", err, listRes)
	}

	// 4. Read with max_bytes truncation.
	readRes, err := findShellTool(t, "shell_read").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`","max_bytes":256}`), tc)
	if err != nil || readRes.IsError {
		t.Fatalf("shell_read failed: %v %+v", err, readRes)
	}

	// 5. Close session.
	closeRes, err := findShellTool(t, "shell_close").Call(ctx, json.RawMessage(`{"session_id":"`+opened.SessionID+`"}`), tc)
	if err != nil || closeRes.IsError || !strings.Contains(resultText(closeRes), `"closed":true`) {
		t.Fatalf("shell_close failed: %v %+v", err, closeRes)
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
