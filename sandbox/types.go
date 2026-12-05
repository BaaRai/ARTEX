package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pinned environment variables, defaults, limits, and labels from CONTRACT.md.
const (
	ModeRequired = "required"
	ModeOff      = "off"

	EnvSandboxMode   = "ARTEX_SANDBOX"
	EnvRunnerURL     = "ARTEX_RUNNER_URL"
	EnvRunnerToken   = "ARTEX_RUNNER_TOKEN"
	EnvWorkerImage   = "ARTEX_WORKER_IMAGE"
	EnvProxyImage    = "ARTEX_EGRESS_PROXY_IMAGE"
	EnvWorkspaceRoot = "ARTEX_WORKSPACE_ROOT"
	EnvAuditRoot     = "ARTEX_AUDIT_ROOT"
	EnvTaskNetPrefix = "ARTEX_TASK_NET_PREFIX"
	EnvEgressNet     = "ARTEX_EGRESS_NET"

	DefaultRunnerURL     = "http://artex-runner:8789"
	DefaultRunnerAddr    = ":8789"
	DefaultWorkerImage   = "artex-worker:local"
	DefaultProxyImage    = "artex-egress-proxy:local"
	DefaultWorkspaceRoot = "/app/data/tasks"
	DefaultAuditRoot     = "/app/data/egress-audit"
	DefaultTaskNetPrefix = "artex-task-"
	DefaultEgressNet     = "egress-net"

	DefaultProxyPort = 3128
	DefaultSocksPort = 1080

	DefaultTimeoutMS = 600000
	MaxTimeoutMS     = 3600000
	MaxOutputBytes   = 1 << 20 // 1 MiB per stream
	MaxEnvValueBytes = 8192
	MaxArgvEntries   = 4096 // more than any command line the kernel would accept

	LabelTask      = "artex.task"
	LabelComponent = "artex.component"
	LabelManagedBy = "artex.managed_by"

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "artex-runner"

	// The worker runs as the panel's tool user: its workspace is data/tasks/<id>, which the
	// panel's file tools write as that user and which the panel's isolation keeps handed to
	// it (0700, see handWorkspaces). Any other uid would lose the mount at the next restart.
	WorkerUID = ToolUID
	WorkerGID = ToolGID

	// The egress proxy of a task runs as its own uid and owns the audit directory.
	ProxyUID = 10001
	ProxyGID = 10001
)

// Typed client / runner errors.
var (
	ErrRunnerUnavailable = errors.New("sandbox runner unavailable")
	ErrUnauthorized      = errors.New("sandbox runner unauthorized")
	ErrBadRequest        = errors.New("sandbox runner invalid request")
	ErrNotFound          = errors.New("sandbox task not found")
	ErrDockerUnavailable = errors.New("sandbox runner cannot reach docker")
)

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv         []string          `json:"argv"`
	Workdir      string            `json:"workdir,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ScopeDomains []string          `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string          `json:"scope_cidrs,omitempty"`
}

// ExecResponse is the response body for POST /v1/tasks/{id}/exec.
type ExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	OK      bool   `json:"ok"`
	Docker  bool   `json:"docker"`
	Workers int    `json:"workers"`
	Version string `json:"version"`
}

// PanelConfig holds panel-side sandbox configuration parsed from env.
type PanelConfig struct {
	Mode        string
	RunnerURL   string
	RunnerToken string
}

// ModeFromEnv reads ARTEX_SANDBOX. Unset/empty defaults to "required".
func ModeFromEnv() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvSandboxMode)))
	switch raw {
	case "", ModeRequired:
		return ModeRequired, nil
	case ModeOff:
		return ModeOff, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q or %q)", EnvSandboxMode, raw, ModeRequired, ModeOff)
	}
}

// PanelConfigFromEnv parses panel sandbox env vars (ARTEX_SANDBOX, ARTEX_RUNNER_URL, ARTEX_RUNNER_TOKEN).
func PanelConfigFromEnv() (PanelConfig, error) {
	mode, err := ModeFromEnv()
	if err != nil {
		return PanelConfig{}, err
	}
	u := strings.TrimSpace(os.Getenv(EnvRunnerURL))
	if u == "" {
		u = DefaultRunnerURL
	}
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: strings.TrimSpace(os.Getenv(EnvRunnerToken)),
	}, nil
}

// IsUnavailable reports whether err indicates the sandbox runner or Docker cannot be reached.
// A caller-side deadline or cancellation is never "unavailable": it fails that one call only.
func IsUnavailable(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return false
	}
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable)
}
