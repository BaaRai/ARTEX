package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	sandboxShellMaxSessions  = 8
	sandboxShellDefRows      = 24
	sandboxShellDefCols      = 80
	sandboxShellMinRows      = 8
	sandboxShellMaxRows      = 120
	sandboxShellMinCols      = 40
	sandboxShellMaxCols      = 240
	sandboxShellDefLines     = 200
	sandboxShellMaxLines     = 500
	sandboxShellDefBytes     = 8192
	sandboxShellMaxBytes     = 65536
	sandboxShellDefQuietMS   = 1500
	sandboxShellMaxQuietMS   = 10000
	sandboxShellDefTimeoutMS = 15000
	sandboxShellMaxTimeoutMS = 30000
	sandboxShellPollInterval = 250 * time.Millisecond
	sandboxShellMaxHexBytes  = 1024
)

var (
	sandboxShellSessionSeq atomic.Uint64
	sandboxShellIDRe       = regexp.MustCompile(`^s[0-9]{1,8}$`)
	sandboxShellTaskIDRe   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)
)

// sandboxShellKeyMap translates norma's named interactive keys into tmux
// send-keys names. Unknown keys are rejected.
var sandboxShellKeyMap = map[string]string{
	"ctrl+c":    "C-c",
	"ctrl+d":    "C-d",
	"ctrl+z":    "C-z",
	"ctrl+l":    "C-l",
	"ctrl+a":    "C-a",
	"ctrl+e":    "C-e",
	"ctrl+u":    "C-u",
	"ctrl+k":    "C-k",
	"enter":     "Enter",
	"return":    "Enter",
	"tab":       "Tab",
	"esc":       "Escape",
	"escape":    "Escape",
	"up":        "Up",
	"down":      "Down",
	"left":      "Left",
	"right":     "Right",
	"backspace": "BSpace",
	"delete":    "DC",
	"home":      "Home",
	"end":       "End",
	"pageup":    "PPage",
	"pagedown":  "NPage",
	"space":     "Space",
}

// SandboxShellSessionTools returns the five interactive-shell tools
// (shell_open, shell_send, shell_read, shell_close, shell_list) backed by tmux
// running inside the task's isolated worker container via ExecInSandbox.
//
// Unlike actool.ShellSessionTools (which spawns local PTYs on the panel host),
// every call here executes inside the worker container (uid 10001, read-only
// rootfs, per-task network and egress proxy) and fails closed if sandbox mode
// is not active or no task sandbox context is present.
func SandboxShellSessionTools() []actool.CoreTool {
	return []actool.CoreTool{
		newSandboxShellOpen(),
		newSandboxShellSend(),
		newSandboxShellRead(),
		newSandboxShellClose(),
		newSandboxShellList(),
	}
}

func sandboxShellSocket(taskID string) string {
	if sandboxShellTaskIDRe.MatchString(taskID) {
		return "/tmp/artex-shell-" + taskID + ".sock"
	}
	sum := sha256.Sum256([]byte(taskID))
	return "/tmp/artex-shell-" + hex.EncodeToString(sum[:8]) + ".sock"
}

func sandboxShellContext(ctx context.Context) (SandboxRunInfo, string, error) {
	if actool.InteractiveShellDisabled() {
		return SandboxRunInfo{}, "", errors.New("interactive shell is globally disabled (AGENT_CORE_DISABLE_INTERACTIVE_SHELL)")
	}
	if !SandboxRequired() {
		return SandboxRunInfo{}, "", errors.New("sandbox interactive shell requires ARTEX_SANDBOX=required")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return SandboxRunInfo{}, "", fmt.Errorf("%w: interactive shell requires a task sandbox context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	return info, sandboxShellSocket(info.TaskID), nil
}

func sandboxShellExec(ctx context.Context, argv []string, tc *actool.ToolContext, timeoutMS int) (sandbox.ExecResponse, error) {
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	if timeoutMS <= 0 {
		timeoutMS = 10000
	}
	return ExecInSandbox(ctx, argv, workDir, timeoutMS, env)
}

func sandboxShellTool(name, desc string, schema map[string]any, readOnly bool, run func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return readOnly },
		Concurrent: func(json.RawMessage) bool { return false },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}

func sandboxShellJSON(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf("marshal: " + err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

func clampInt(v, def, lo, hi int) int {
	if v <= 0 {
		return def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func validSandboxSessionID(id string) bool {
	return sandboxShellIDRe.MatchString(id)
}

func parseHexBytesArg(hexArgs []string) ([]string, error) {
	if len(hexArgs) > sandboxShellMaxHexBytes {
		return nil, fmt.Errorf("hex payload exceeds max %d bytes", sandboxShellMaxHexBytes)
	}
	out := make([]string, 0, len(hexArgs))
	for _, raw := range hexArgs {
		s := strings.TrimSpace(raw)
		s = strings.TrimPrefix(strings.TrimPrefix(s, "0x"), "0X")
		if len(s) == 0 || len(s) > 2 {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		v, err := strconv.ParseUint(s, 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid hex byte: %q", raw)
		}
		out = append(out, fmt.Sprintf("%02x", v))
	}
	return out, nil
}

type sandboxTmuxSession struct {
	SessionID string `json:"session_id"`
	Running   bool   `json:"running"`
	Command   string `json:"command,omitempty"`
}

func listSandboxTmuxSessions(ctx context.Context, sock string, tc *actool.ToolContext) ([]sandboxTmuxSession, error) {
	resp, err := sandboxShellExec(ctx, []string{
		"tmux", "-S", sock, "list-sessions", "-F", "#{session_name}\t#{pane_dead}\t#{pane_current_command}",
	}, tc, 5000)
	if err != nil {
		return nil, err
	}
	if resp.ExitCode != 0 {
		// tmux exits 1 with "no server running" or "can't find session" when empty.
		combined := strings.ToLower(resp.Stderr + resp.Stdout)
		if strings.Contains(combined, "no server running") || strings.Contains(combined, "no such file") || strings.Contains(combined, "failed to connect") {
			return nil, nil
		}
		return nil, fmt.Errorf("tmux list-sessions failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr))
	}
	var out []sandboxTmuxSession
	for _, line := range strings.Split(strings.TrimSpace(resp.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		sid := parts[0]
		if !validSandboxSessionID(sid) {
			continue
		}
		dead := len(parts) > 1 && parts[1] == "1"
		cmd := ""
		if len(parts) > 2 {
			cmd = parts[2]
		}
		out = append(out, sandboxTmuxSession{
			SessionID: sid,
			Running:   !dead,
			Command:   cmd,
		})
	}
	return out, nil
}

func captureSandboxTmuxPane(ctx context.Context, sock, sid string, tc *actool.ToolContext, screen bool, maxLines, maxBytes int) (output string, running bool, exitCode *int, truncated bool, err error) {
	// Query pane liveness and exit code first.
	stResp, err := sandboxShellExec(ctx, []string{
		"tmux", "-S", sock, "display-message", "-p", "-t", sid, "#{pane_dead}\t#{pane_dead_status}",
	}, tc, 5000)
	if err != nil {
		return "", false, nil, false, err
	}
	if stResp.ExitCode != 0 {
		return "", false, nil, false, fmt.Errorf("session not found: %s", sid)
	}
	parts := strings.SplitN(strings.TrimSpace(stResp.Stdout), "\t", 2)
	dead := len(parts) > 0 && parts[0] == "1"
	running = !dead
	if dead && len(parts) > 1 && parts[1] != "" {
		if n, parseErr := strconv.Atoi(parts[1]); parseErr == nil {
			exitCode = &n
		}
	}

	argv := []string{"tmux", "-S", sock, "capture-pane", "-p", "-J", "-t", sid}
	if !screen {
		argv = append(argv, "-S", fmt.Sprintf("-%d", maxLines))
	}
	capResp, err := sandboxShellExec(ctx, argv, tc, 5000)
	if err != nil {
		return "", running, exitCode, false, err
	}
	if capResp.ExitCode != 0 {
		return "", running, exitCode, false, fmt.Errorf("capture-pane failed (exit %d): %s", capResp.ExitCode, strings.TrimSpace(capResp.Stderr))
	}
	out := capResp.Stdout
	if len(out) > maxBytes {
		out = out[len(out)-maxBytes:]
		truncated = true
	}
	return out, running, exitCode, truncated, nil
}

func waitSandboxTmuxSettled(ctx context.Context, sock, sid string, tc *actool.ToolContext, pr *regexp.Regexp, quietMS, timeoutMS int) (output string, doneBy string, running bool, exitCode *int, truncated bool, err error) {
	deadline := time.Now().Add(time.Duration(timeoutMS) * time.Millisecond)
	quietDur := time.Duration(quietMS) * time.Millisecond
	var lastOut string
	lastChange := time.Now()
	first := true
	for {
		out, run, ec, trunc, capErr := captureSandboxTmuxPane(ctx, sock, sid, tc, false, sandboxShellDefLines, sandboxShellDefBytes)
		if capErr != nil {
			return "", "error", false, nil, false, capErr
		}
		if first || out != lastOut {
			lastOut = out
			lastChange = time.Now()
			first = false
		}
		if !run {
			return out, "exit", false, ec, trunc, nil
		}
		if pr != nil && pr.MatchString(strings.TrimRight(out, "\r\n")) {
			return out, "prompt", true, nil, trunc, nil
		}
		if time.Since(lastChange) >= quietDur {
			return out, "quiet", true, nil, trunc, nil
		}
		if time.Now().After(deadline) {
			return out, "timeout", true, nil, trunc, nil
		}
		select {
		case <-ctx.Done():
			return out, "cancelled", run, ec, trunc, ctx.Err()
		case <-time.After(sandboxShellPollInterval):
		}
	}
}

func newSandboxShellOpen() actool.CoreTool {
	desc := "Open a persistent interactive PTY session inside the task's isolated worker container (for msfconsole, ssh, mysql/psql/python REPLs, password prompts, or interactive nc). Returns session_id. Use Bash for one-shot commands. mode: interactive (wait for initial prompt/silence) | hands-free (default, return immediately and poll with shell_read). Always call shell_close when done."
	schema := obj(map[string]any{
		"command":          str("interactive program to run inside the worker container, e.g. 'msfconsole -q', 'python3', or 'ssh user@host'"),
		"mode":             str("interactive | hands-free (default)"),
		"prompt_regex":     str("optional regex matching the prompt at the end of output to stop waiting early"),
		"rows":             map[string]any{"type": "integer", "description": "optional PTY rows (8-120, default 24)"},
		"cols":             map[string]any{"type": "integer", "description": "optional PTY columns (40-240, default 80)"},
		"quiet_ms":         map[string]any{"type": "integer", "description": "optional silence threshold in ms for interactive mode (default 1500, max 10000)"},
		"startup_grace_ms": map[string]any{"type": "integer", "description": "optional wait cap in ms for interactive mode (default 15000, max 30000)"},
	}, "command")
	return sandboxShellTool("shell_open", desc, schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		info, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			Command        string `json:"command"`
			Mode           string `json:"mode"`
			PromptRegex    string `json:"prompt_regex"`
			Rows           int    `json:"rows"`
			Cols           int    `json:"cols"`
			QuietMs        int    `json:"quiet_ms"`
			StartupGraceMs int    `json:"startup_grace_ms"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_open arguments: " + err.Error()), nil
		}
		if strings.TrimSpace(a.Command) == "" {
			return actool.Errorf("command is required"), nil
		}
		mode := strings.TrimSpace(a.Mode)
		if mode == "" {
			mode = "hands-free"
		}
		switch mode {
		case "hands-free", "interactive":
		case "dispatch", "monitor":
			return actool.Errorf("mode " + mode + " is not supported in sandbox mode; use interactive or hands-free"), nil
		default:
			return actool.Errorf("mode must be interactive or hands-free"), nil
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, reErr := regexp.Compile(a.PromptRegex)
			if reErr != nil {
				return actool.Errorf("invalid prompt_regex: " + reErr.Error()), nil
			}
			pr = re
		}
		existing, err := listSandboxTmuxSessions(ctx, sock, tc)
		if err != nil {
			return actool.Errorf("failed to inspect interactive sessions: " + err.Error()), nil
		}
		if len(existing) >= sandboxShellMaxSessions {
			return actool.Errorf(fmt.Sprintf("maximum concurrent interactive sessions reached (%d); close an existing session with shell_close first", sandboxShellMaxSessions)), nil
		}

		sid := fmt.Sprintf("s%d", sandboxShellSessionSeq.Add(1))
		rows := clampInt(a.Rows, sandboxShellDefRows, sandboxShellMinRows, sandboxShellMaxRows)
		cols := clampInt(a.Cols, sandboxShellDefCols, sandboxShellMinCols, sandboxShellMaxCols)
		workDir := ""
		if tc != nil {
			workDir = tc.WorkingDir
		}
		cWorkdir := containerWorkdir(info.TaskDir, workDir)

		resp, err := sandboxShellExec(ctx, []string{
			"tmux", "-S", sock, "new-session", "-d",
			"-s", sid,
			"-x", strconv.Itoa(cols),
			"-y", strconv.Itoa(rows),
			"-c", cWorkdir,
			"--", "bash", "-c", a.Command,
		}, tc, 10000)
		if err != nil {
			return actool.Errorf("failed to open sandbox session: " + err.Error()), nil
		}
		if resp.ExitCode != 0 {
			return actool.Errorf(fmt.Sprintf("failed to open sandbox session (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))), nil
		}
		// Keep exited panes inspectable by shell_read until shell_close is called.
		_, _ = sandboxShellExec(ctx, []string{"tmux", "-S", sock, "set-option", "-t", sid, "remain-on-exit", "on"}, tc, 5000)

		if mode == "hands-free" {
			return sandboxShellJSON(map[string]any{"session_id": sid, "state": "running"})
		}
		quietMS := clampInt(a.QuietMs, sandboxShellDefQuietMS, 250, sandboxShellMaxQuietMS)
		waitCapMS := clampInt(a.StartupGraceMs, sandboxShellDefTimeoutMS, 500, sandboxShellMaxTimeoutMS)
		out, by, running, ec, trunc, err := waitSandboxTmuxSettled(ctx, sock, sid, tc, pr, quietMS, waitCapMS)
		if err != nil {
			return actool.Errorf("session opened (" + sid + ") but initial read failed: " + err.Error()), nil
		}
		res := map[string]any{
			"session_id": sid,
			"state":      "running",
			"done_by":    by,
			"output":     out,
			"running":    running,
			"truncated":  trunc,
		}
		if !running {
			res["state"] = "exited"
			if ec != nil {
				res["exit_code"] = *ec
			}
		}
		return sandboxShellJSON(res)
	})
}

func newSandboxShellSend() actool.CoreTool {
	desc := "Send input or keys to a sandbox interactive session. Supports text (literal), submit (Enter), named keys (ctrl+c/ctrl+d/enter/tab/esc/up/down/left/right), hex bytes, and bracketed paste. wait=true (default) waits for prompt/silence and returns the updated pane output."
	schema := obj(map[string]any{
		"session_id":   str("session id returned by shell_open"),
		"text":         str("literal text to type (no automatic Enter)"),
		"submit":       map[string]any{"type": "boolean", "description": "append Enter after text"},
		"keys":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "named keys: ctrl+c, ctrl+d, enter, tab, esc, up, down, left, right"},
		"hex":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "raw bytes in hex, e.g. ['0x1b','0x5b','0x41']"},
		"paste":        str("multi-line bracketed paste payload"),
		"wait":         map[string]any{"type": "boolean", "description": "wait synchronously for prompt or silence (default true)"},
		"prompt_regex": str("optional prompt regex to stop waiting early"),
		"quiet_ms":     map[string]any{"type": "integer", "description": "silence threshold in ms (default 1500, max 10000)"},
		"timeout_ms":   map[string]any{"type": "integer", "description": "hard wait timeout in ms (default 15000, max 30000)"},
	}, "session_id")
	return sandboxShellTool("shell_send", desc, schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID   string   `json:"session_id"`
			Text        string   `json:"text"`
			Paste       string   `json:"paste"`
			PromptRegex string   `json:"prompt_regex"`
			Submit      bool     `json:"submit"`
			Keys        []string `json:"keys"`
			Hex         []string `json:"hex"`
			Wait        *bool    `json:"wait"`
			QuietMs     int      `json:"quiet_ms"`
			TimeoutMs   int      `json:"timeout_ms"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_send arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		if a.Text == "" && !a.Submit && len(a.Keys) == 0 && len(a.Hex) == 0 && a.Paste == "" {
			return actool.Errorf("nothing to send (give at least one of text/submit/keys/hex/paste)"), nil
		}
		var pr *regexp.Regexp
		if a.PromptRegex != "" {
			re, reErr := regexp.Compile(a.PromptRegex)
			if reErr != nil {
				return actool.Errorf("invalid prompt_regex: " + reErr.Error()), nil
			}
			pr = re
		}
		tmuxKeys := make([]string, 0, len(a.Keys))
		for _, k := range a.Keys {
			mapped, ok := sandboxShellKeyMap[strings.ToLower(strings.TrimSpace(k))]
			if !ok {
				return actool.Errorf("unknown key: " + k), nil
			}
			tmuxKeys = append(tmuxKeys, mapped)
		}
		hexBytes, err := parseHexBytesArg(a.Hex)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}

		// Verify session exists and is running before sending input.
		_, running, ec, _, err := captureSandboxTmuxPane(ctx, sock, a.SessionID, tc, false, 10, 1024)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !running {
			codeStr := "unknown"
			if ec != nil {
				codeStr = strconv.Itoa(*ec)
			}
			return actool.Errorf("session has ended (exit " + codeStr + "); use shell_read to read the tail of the output, or shell_close"), nil
		}

		sendArgv := func(argv []string) error {
			resp, execErr := sandboxShellExec(ctx, argv, tc, 5000)
			if execErr != nil {
				return execErr
			}
			if resp.ExitCode != 0 {
				return fmt.Errorf("tmux send-keys failed (exit %d): %s", resp.ExitCode, strings.TrimSpace(resp.Stderr+resp.Stdout))
			}
			return nil
		}

		if a.Text != "" {
			if err := sendArgv([]string{"tmux", "-S", sock, "send-keys", "-t", a.SessionID, "-l", "--", a.Text}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if a.Submit {
			if err := sendArgv([]string{"tmux", "-S", sock, "send-keys", "-t", a.SessionID, "Enter"}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if len(tmuxKeys) > 0 {
			argv := append([]string{"tmux", "-S", sock, "send-keys", "-t", a.SessionID}, tmuxKeys...)
			if err := sendArgv(argv); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if len(hexBytes) > 0 {
			argv := append([]string{"tmux", "-S", sock, "send-keys", "-t", a.SessionID, "-H"}, hexBytes...)
			if err := sendArgv(argv); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if a.Paste != "" {
			bracketed := "\x1b[200~" + a.Paste + "\x1b[201~"
			if err := sendArgv([]string{"tmux", "-S", sock, "send-keys", "-t", a.SessionID, "-l", "--", bracketed}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}

		wait := a.Wait == nil || *a.Wait
		if !wait {
			return sandboxShellJSON(map[string]any{"session_id": a.SessionID, "sent": true, "running": true})
		}
		quietMS := clampInt(a.QuietMs, sandboxShellDefQuietMS, 250, sandboxShellMaxQuietMS)
		timeoutMS := clampInt(a.TimeoutMs, sandboxShellDefTimeoutMS, 500, sandboxShellMaxTimeoutMS)
		out, by, run, exitC, trunc, err := waitSandboxTmuxSettled(ctx, sock, a.SessionID, tc, pr, quietMS, timeoutMS)
		if err != nil {
			return actool.Errorf("input sent but reading output failed: " + err.Error()), nil
		}
		res := map[string]any{
			"session_id": a.SessionID,
			"output":     out,
			"done_by":    by,
			"running":    run,
			"truncated":  trunc,
		}
		if exitC != nil {
			res["exit_code"] = *exitC
		}
		return sandboxShellJSON(res)
	})
}

func newSandboxShellRead() actool.CoreTool {
	desc := "Read output from a sandbox interactive session without sending input. view=stream (default) captures recent scrollback lines; view=screen captures the visible terminal viewport."
	schema := obj(map[string]any{
		"session_id": str("session id"),
		"view":       str("stream (default) | screen"),
		"max_lines":  map[string]any{"type": "integer", "description": "maximum scrollback lines in stream view (1-500, default 200)"},
		"max_bytes":  map[string]any{"type": "integer", "description": "maximum bytes to return (256-65536, default 8192)"},
	}, "session_id")
	return sandboxShellTool("shell_read", desc, schema, true, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID string `json:"session_id"`
			View      string `json:"view"`
			MaxLines  int    `json:"max_lines"`
			MaxBytes  int    `json:"max_bytes"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_read arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		view := strings.TrimSpace(a.View)
		if view == "" {
			view = "stream"
		}
		if view != "stream" && view != "screen" {
			return actool.Errorf("view must be stream or screen"), nil
		}
		maxLines := clampInt(a.MaxLines, sandboxShellDefLines, 1, sandboxShellMaxLines)
		maxBytes := clampInt(a.MaxBytes, sandboxShellDefBytes, 256, sandboxShellMaxBytes)
		out, running, ec, trunc, err := captureSandboxTmuxPane(ctx, sock, a.SessionID, tc, view == "screen", maxLines, maxBytes)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		res := map[string]any{
			"session_id": a.SessionID,
			"view":       view,
			"output":     out,
			"running":    running,
			"truncated":  trunc,
		}
		if ec != nil {
			res["exit_code"] = *ec
		}
		return sandboxShellJSON(res)
	})
}

func newSandboxShellClose() actool.CoreTool {
	schema := obj(map[string]any{"session_id": str("session id")}, "session_id")
	return sandboxShellTool("shell_close", "Close a sandbox interactive session (kills the tmux session and its processes inside the worker container).", schema, false, func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		var a struct {
			SessionID string `json:"session_id"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("invalid shell_close arguments: " + err.Error()), nil
		}
		if !validSandboxSessionID(a.SessionID) {
			return actool.Errorf("invalid session_id: " + a.SessionID), nil
		}
		resp, err := sandboxShellExec(ctx, []string{"tmux", "-S", sock, "kill-session", "-t", a.SessionID}, tc, 5000)
		if err != nil {
			return actool.Errorf("failed to close session: " + err.Error()), nil
		}
		if resp.ExitCode != 0 {
			return actool.Errorf("session not found: " + a.SessionID), nil
		}
		return sandboxShellJSON(map[string]any{"session_id": a.SessionID, "closed": true})
	})
}

func newSandboxShellList() actool.CoreTool {
	schema := obj(map[string]any{})
	return sandboxShellTool("shell_list", "List active sandbox interactive sessions for the current task.", schema, true, func(ctx context.Context, _ json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		_, sock, err := sandboxShellContext(ctx)
		if err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		sessions, err := listSandboxTmuxSessions(ctx, sock, tc)
		if err != nil {
			return actool.Errorf("failed to list sessions: " + err.Error()), nil
		}
		if sessions == nil {
			sessions = []sandboxTmuxSession{}
		}
		return sandboxShellJSON(map[string]any{"sessions": sessions})
	})
}
