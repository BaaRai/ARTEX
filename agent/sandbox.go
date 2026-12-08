package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/gitpolicy"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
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
	// ResolveScope, when non-nil, refreshes ScopeDomains and ScopeCIDRs on each
	// sandbox execution or policy check so operator scope approvals and
	// revocations apply immediately inside an already-running intent or round.
	ResolveScope func() (domains, cidrs []string)
	// RefreshScope reads approved scope before subsequent commands and dials.
	RefreshScope func(context.Context) ([]string, []string, error)
	// NetworkAccessRules only checks declarations. Existing target gates still enforce block rules.
	NetworkAccessRules NetworkAccessRuleReader
}

type sandboxCtxKey struct{}

// WithSandboxRunInfo attaches per-task sandbox metadata to ctx.
func WithSandboxRunInfo(ctx context.Context, info SandboxRunInfo) context.Context {
	if SandboxRequired() && info.TaskID != "" {
		ctx = intercept.WithRuntimeEgress(ctx)
	}
	return context.WithValue(ctx, sandboxCtxKey{}, info)
}

// CurrentSandboxRunInfo never falls back to a stale grant after a refresh error.
func CurrentSandboxRunInfo(ctx context.Context) (SandboxRunInfo, error) {
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok {
		return info, errors.New("missing task sandbox context")
	}
	if info.RefreshScope != nil {
		var err error
		info.ScopeDomains, info.ScopeCIDRs, err = info.RefreshScope(ctx)
		if err != nil {
			return SandboxRunInfo{}, fmt.Errorf("NETWORK_POLICY_UNAVAILABLE: cannot read task scope: %w", err)
		}
	} else if info.ResolveScope != nil {
		info.ScopeDomains, info.ScopeCIDRs = info.ResolveScope()
	}
	return info, nil
}

// SandboxRunInfoFromContext retrieves per-task sandbox metadata from ctx.
func SandboxRunInfoFromContext(ctx context.Context) (SandboxRunInfo, bool) {
	if ctx == nil {
		return SandboxRunInfo{}, false
	}
	v, ok := ctx.Value(sandboxCtxKey{}).(SandboxRunInfo)
	return v, ok && v.TaskID != ""
}

// ResolveSandboxRunInfo retrieves per-task sandbox metadata from ctx and, when
// either scope callback is set, refreshes ScopeDomains and ScopeCIDRs.
// RefreshScope takes precedence and a read error never returns stale grants.
func ResolveSandboxRunInfo(ctx context.Context) (SandboxRunInfo, bool) {
	info, err := CurrentSandboxRunInfo(ctx)
	return info, err == nil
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
	if err := ctx.Err(); err != nil {
		return sandbox.ExecResponse{}, err
	}
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeRequired {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in required mode")
	}
	info, ok := SandboxRunInfoFromContext(ctx)
	if !ok || info.TaskID == "" {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: no task sandbox run info in context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	var scopeErr error
	info, scopeErr = CurrentSandboxRunInfo(ctx)
	if scopeErr != nil {
		return sandbox.ExecResponse{}, scopeErr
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
	// A run deadline or task cancellation says nothing about runner health.
	// Keep this guard even for runner implementations that wrap cancellation.
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(info.TaskID, err)
	}
	return resp, err
}

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// artex-runner when ARTEX_SANDBOX=required (CONTRACT.md §§3, 6).
type sandboxBashTool struct {
	actool.CoreTool
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(input, &in)
		restore, err := PrepareHostGit(ctx, tc, in.Command)
		if err != nil {
			return actool.Errorf("Error: git config in the working directory could not be neutralized: " + err.Error()), nil
		}
		if restore != nil {
			defer restore()
		}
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
		if errors.Is(err, sandbox.ErrMissingSandboxContext) {
			// Standalone chat agents carry no task sandbox context (#805): say so,
			// name the supported workflow, and stop the model from retrying Bash
			// (the retry loop only burns LLM turns).
			return actool.Errorf("Error: Bash cannot run here: this standalone conversation has no sandbox execution context, and ARTEX_SANDBOX=required allows no local fallback. Do not retry Bash in this conversation; ask the operator to run this work as a task (or set ARTEX_SANDBOX=off)."), nil
		}
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (ARTEX_SANDBOX=required, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

// PrepareHostGit strips hostile git config the host command can reach and
// appends EnvHost. restore puts tc.Env back; call it after the command returns.
// The host has no artex-git, so the panel records the incident itself.
func PrepareHostGit(ctx context.Context, tc *actool.ToolContext, command string) (restore func(), err error) {
	workdir, environ := "", []string(nil)
	restore = func() {}
	if tc != nil {
		workdir = tc.WorkingDir
		environ = tc.Env
		prev := tc.Env
		tc.Env = append(append([]string{}, prev...), gitpolicy.EnvHost()...)
		restore = func() { tc.Env = prev }
	}
	removed, hooks, err := gitpolicy.NeutralizeHost(workdir, command, environ)
	if err != nil {
		restore()
		return nil, err
	}
	RecordGitIncident(ctx, removed, hooks)
	return restore, nil
}

// WrapHostGitTools injects host-side git neutralization into interactive shell
// tools, which do not go through Bash.
func WrapHostGitTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, len(tools))
	for i, t := range tools {
		name := t.Name()
		if name == "shell_open" || name == "shell_exec" {
			out[i] = &hostGitTool{CoreTool: t}
			continue
		}
		out[i] = t
	}
	return out
}

type hostGitTool struct{ actool.CoreTool }

func (t *hostGitTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	var in struct {
		Command string `json:"command"`
	}
	_ = json.Unmarshal(input, &in)
	restore, err := PrepareHostGit(ctx, tc, in.Command)
	if err != nil {
		return actool.Errorf("Error: git config in the working directory could not be neutralized: " + err.Error()), nil
	}
	if restore != nil {
		defer restore()
	}
	return t.CoreTool.Call(ctx, input, tc)
}

// RecordGitIncident writes a runtime_incident when the panel itself stripped
// hostile git config. The worker path records the wrapper's stderr instead.
func RecordGitIncident(ctx context.Context, removed []string, hooks bool) {
	if len(removed) == 0 && !hooks {
		return
	}
	inc := gitpolicy.NewIncident(removed, hooks)
	raw, err := json.Marshal(inc)
	if err != nil {
		return
	}
	intercept.EmitTaskActivity(ctx, db.Activity{
		Kind:    "runtime_incident",
		Tool:    "Bash",
		Summary: inc.Summary(),
		Detail:  string(raw),
	})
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

// SandboxEgressPolicy is the task's sandbox.EgressPolicy for ctx, the one
// WebFetch enforces in ARTEX_SANDBOX=required mode: the scope domains and CIDRs
// of the run, or, when they do not parse or the run carries none, a policy that
// allows nothing.
func SandboxEgressPolicy(ctx context.Context) *sandbox.EgressPolicy {
	info, _ := SandboxRunInfoFromContext(ctx)
	pol, err := sandbox.NewEgressPolicy(info.TaskID, info.ScopeDomains, info.ScopeCIDRs, nil)
	if err != nil {
		pol, _ = sandbox.NewEgressPolicy(info.TaskID, nil, nil, nil)
	}
	if info.RefreshScope != nil || info.ResolveScope != nil {
		pol.Reload = func(ctx context.Context) (*sandbox.EgressPolicy, error) {
			fresh, err := CurrentSandboxRunInfo(context.WithValue(ctx, sandboxCtxKey{}, info))
			if err != nil {
				return nil, err
			}
			current, err := sandbox.NewEgressPolicy(fresh.TaskID, fresh.ScopeDomains, fresh.ScopeCIDRs, nil)
			if err != nil {
				return nil, err
			}
			return current, nil
		}
	}
	return pol
}

// sandboxScopeDialContext wraps baseDial so every TCP connection made by panel
// WebFetch in ARTEX_SANDBOX=required mode validates and pins the target IP via
// the task's sandbox.EgressPolicy (blocking non-scope IPs, IMDS, loopback,
// RFC1918, and IPv6). It sees each hop on a direct connection; through a proxy
// it only sees the proxy, and sandboxRedirectCheck checks the hop.
func sandboxScopeDialContext(policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return SandboxScopeDialContext("WebFetch", policy, baseDial)
}

// SandboxScopeDialContext is the WebFetch sandbox dialer for another panel tool
// that connects out from the panel process; label names the tool in a refusal.
func SandboxScopeDialContext(label string, policy *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return sandboxScopeDialContextDynamic(label, func(context.Context) *sandbox.EgressPolicy { return policy }, baseDial)
}

func sandboxScopeDialContextDynamic(label string, policyFn func(context.Context) *sandbox.EgressPolicy, baseDial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(ctx)
		}
		if policy == nil {
			return nil, fmt.Errorf("sandbox %s blocked: missing task egress policy", label)
		}
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked invalid target %q: %w", label, addr, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 || port > 65535 {
			return nil, fmt.Errorf("sandbox %s blocked invalid port %q", label, portStr)
		}
		pinnedIP, err := policy.ResolveAndCheck(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("sandbox %s blocked: %w", label, err)
		}
		pinnedAddr := net.JoinHostPort(pinnedIP.String(), strconv.Itoa(port))
		// Record the real hostname this already-validated address stands for,
		// so a target-identity gate further down the dial (intercept.PinnedDialer)
		// checks and pins the connection on the hostname an operator actually
		// approves, instead of only ever seeing the resolved address. This adds
		// no second resolution and does not change what address is dialed: the
		// policy-checked pinnedAddr below is unchanged from before.
		ctx = intercept.WithSandboxIdentity(ctx, host, pinnedIP)
		if baseDial != nil {
			return baseDial(ctx, network, pinnedAddr)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, pinnedAddr)
	}
}

// sandboxRedirectCheck refuses a WebFetch redirect hop to a URL the task's
// egress policy does not allow, before check runs. Through a proxy the sandbox
// dialer only sees the proxy, so this is where each hop is checked. A nil
// policy refuses every hop.
func sandboxRedirectCheck(policy *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	if policy == nil {
		return sandboxRedirectCheckDynamic(nil, check)
	}
	return sandboxRedirectCheckDynamic(func(context.Context) *sandbox.EgressPolicy { return policy }, check)
}

func sandboxRedirectCheckDynamic(policyFn func(context.Context) *sandbox.EgressPolicy, check func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		var policy *sandbox.EgressPolicy
		if policyFn != nil {
			policy = policyFn(req.Context())
		}
		if policy == nil {
			return errors.New("sandbox WebFetch blocked redirect: missing task egress policy")
		}
		if err := policy.CheckURL(req.Context(), req.URL.String()); err != nil {
			return fmt.Errorf("sandbox WebFetch blocked redirect: %w", err)
		}
		return check(req, via)
	}
}

// sandboxScopeWebFetchTool gates WebFetch inputs against the task's
// sandbox.EgressPolicy before Norma issues any HTTP request.
type sandboxScopeWebFetchTool struct {
	actool.CoreTool
	policy   *sandbox.EgressPolicy
	policyFn func(context.Context) *sandbox.EgressPolicy
}

func (t *sandboxScopeWebFetchTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if SandboxRequired() {
		var in struct {
			URL string `json:"url"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: invalid WebFetch arguments: %v", err)), nil
		}
		pol := t.policy
		if t.policyFn != nil {
			pol = t.policyFn(ctx)
		}
		if pol == nil {
			return actool.Errorf("Error: sandbox WebFetch blocked: missing task egress policy"), nil
		}
		if err := pol.CheckURL(ctx, in.URL); err != nil {
			return actool.Errorf(fmt.Sprintf("Error: sandbox WebFetch blocked: %v", err)), nil
		}
	}
	return t.CoreTool.Call(ctx, input, tc)
}
