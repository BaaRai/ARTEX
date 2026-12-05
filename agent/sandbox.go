package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, fakes in unit tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

// SandboxExecutor wires the panel's sandbox mode and runner client into agent tools.
type SandboxExecutor struct {
	Mode          string
	Runner        SandboxRunner
	OnUnavailable func(taskID string, err error)
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox executor.
func SetSandboxExecutor(ex *SandboxExecutor) {
	activeSandboxExecutor.Store(ex)
}

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor {
	return activeSandboxExecutor.Load()
}

// SandboxRequired reports whether the process-wide sandbox executor is in required mode.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeRequired
}

// SandboxRunInfo carries per-task sandbox metadata on context.Context.
type SandboxRunInfo struct {
	TaskID       string
	TaskDir      string // panel host path for /app/data/tasks/<id>
	ScopeDomains []string
	ScopeCIDRs   []string
	// ScopeErr is set when the task's egress scope could not be resolved. The
	// scope lists are then empty and every sandbox exec and panel-side fetch of
	// the task is refused (fail closed), never run with an empty or open scope.
	ScopeErr error
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	return v, ok && v.TaskID != ""
}

// containerWorkdir maps a panel WorkingDir under TaskDir onto /workspace inside the worker.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	rel, err := filepath.Rel(filepath.Clean(taskDir), filepath.Clean(workingDir))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "/workspace"
	}
	return path.Clean("/workspace/" + filepath.ToSlash(rel))
}

// ExecInSandbox runs argv inside the task's worker container via the configured runner.
// In ARTEX_SANDBOX=required mode it fails closed (no local fallback) and notifies
// OnUnavailable when the runner cannot be reached so the engine pauses the task.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: missing task sandbox context (no local fallback)", sandbox.ErrRunnerUnavailable)
	}
	if info.ScopeErr != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox exec refused, egress scope unresolved: %w", info.ScopeErr)
	}
	if ex.Runner == nil {
		err := fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		if ex.OnUnavailable != nil {
			ex.OnUnavailable(info.TaskID, err)
		}
		return sandbox.ExecResponse{}, err
	}
	req := sandbox.ExecRequest{
		Argv:         argv,
		Workdir:      containerWorkdir(info.TaskDir, workingDir),
		TimeoutMS:    timeoutMS,
		Env:          sandbox.FilterPanelEnv(env),
		ScopeDomains: info.ScopeDomains,
		ScopeCIDRs:   info.ScopeCIDRs,
	}
	resp, err := ex.Runner.Exec(ctx, info.TaskID, req)
	// A dead caller context (tool timeout, cancel, pause) is a per-call failure, not
	// proof the runner is down; only genuine unavailability pauses the task.
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// NewBashTool is the SDK Bash tool for callers outside the agent package (custom
// command tools): with ARTEX_SANDBOX=required it runs in the task's worker
// container, otherwise it is the SDK tool unchanged.
func NewBashTool() actool.CoreTool { return &sandboxBashTool{CoreTool: actool.NewBash()} }

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// artex-runner when ARTEX_SANDBOX=required (CONTRACT.md §§3, 6).
type sandboxBashTool struct {
	actool.CoreTool
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		return t.CoreTool.Call(ctx, input, tc)
	}
	var in struct {
		Command   string `json:"command"`
		TimeoutMS int    `json:"timeout_ms"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, in.TimeoutMS, env)
	if err != nil {
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

// SandboxEgressPolicy builds the egress policy of the task whose sandbox metadata
// ctx carries: its scope domains and CIDRs, nothing else. A task without scope, or
// one whose scope does not parse, gets a policy that allows no host.
func SandboxEgressPolicy(ctx context.Context) *sandbox.EgressPolicy {
	info, _ := SandboxRunInfoFromContext(ctx)
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil || info.ScopeErr != nil {
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
	}
	return pol
}

// SandboxScopeDialContext is the WebFetch sandbox dialer for another panel tool that
// connects out from the panel process (http tools): every connection is checked
// against policy and dials only the IP it resolved and allowed. label names the tool
// in a refusal.
func SandboxScopeDialContext(label string, policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		ip, err := policy.ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
		}
		pinned := net.JoinHostPort(ip.String(), strconv.Itoa(port))
		if baseDial != nil {
			return baseDial(ctx, network, pinned)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinned)
	}
}

// sandboxScopeDialContext wraps baseDial so that, in ARTEX_SANDBOX=required mode,
// every TCP connection the panel's WebFetch makes validates and pins the target IP
// through the egress policy of the task the call belongs to (blocking non-scope IPs,
// IMDS, loopback, RFC1918 and IPv6 across all hops and redirects). The policy is
// read from the dial context, which carries the request's values, so one tool can
// serve many tasks.
func sandboxScopeDialContext(baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !SandboxRequired() {
			if baseDial != nil {
				return baseDial(ctx, network, addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox WebFetch blocked invalid target %q: %w", addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox WebFetch blocked invalid port %q", portStr)
		}
		pinnedIP, err := SandboxEgressPolicy(ctx).ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("sandbox WebFetch blocked: %w", err)
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		if baseDial != nil {
			return baseDial(ctx, network, pinnedAddr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinnedAddr)
	}
}

// sandboxScopeWebFetchTool gates WebFetch inputs against the calling task's egress
// policy before Norma issues any HTTP request. Outside required mode it is a no-op.
type sandboxScopeWebFetchTool struct {
	actool.CoreTool
}

func (t *sandboxScopeWebFetchTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if SandboxRequired() {
		var in struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid WebFetch arguments: %v", err)), nil
		}
		if _, ok := SandboxRunInfoFromContext(ctx); !ok {
			return actool.Errorf("Error: sandbox WebFetch blocked: missing task sandbox context (no local fallback)"), nil
		}
		if err := SandboxEgressPolicy(ctx).CheckURL(ctx, in.URL); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: sandbox WebFetch blocked: %v", err)), nil
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}
