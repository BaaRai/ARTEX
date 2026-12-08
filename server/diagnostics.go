package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// GET /api/diagnostics answers why a fresh install or task cannot run. It always
// answers 200; each check carries its own status, and the stable ids and hint
// codes are translated by the web UI. Detail is a short English fact.

// The statuses a diagnostic check can carry.
const (
	diagOK    = "ok"
	diagWarn  = "warn"
	diagError = "error"
	diagSkip  = "skip"
)

type diagnosticCheck struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

type diagnosticBuild struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

type diagnosticsResponse struct {
	OK     bool              `json:"ok"`
	Checks []diagnosticCheck `json:"checks"`
	Build  diagnosticBuild   `json:"build"`
}

func diagCheck(id, status, detail, hint string) diagnosticCheck {
	return diagnosticCheck{ID: id, Status: status, Detail: detail, Hint: hint}
}

func (s *Server) diagnostics(w http.ResponseWriter, r *http.Request) {
	bi := currentBuildInfo(BuildVersion, BuildCommit)
	commit := bi.Commit
	if len(commit) > 7 {
		commit = commit[:7]
	}
	buildDetail := fmt.Sprintf("%s (%s)", bi.Version, commit)
	if commit == "" {
		buildDetail = fmt.Sprintf("%s (unknown commit)", bi.Version)
	}

	checks := []diagnosticCheck{
		s.diagDatabase(r.Context()),
		s.diagSandboxMode(),
		s.diagSandboxRunner(r.Context()),
		s.diagLLM(),
		s.diagSecretKey(),
		s.diagDataDir(r.Context()),
		s.diagEgressAudit(),
		diagCheck("build", diagOK, buildDetail, ""),
	}
	ok := true
	for _, c := range checks {
		if c.Status == diagError {
			ok = false
		}
	}
	writeJSON(w, http.StatusOK, diagnosticsResponse{
		OK:     ok,
		Checks: checks,
		Build:  diagnosticBuild{Version: bi.Version, Commit: commit},
	})
}

func (s *Server) diagDatabase(ctx context.Context) diagnosticCheck {
	connected := s.readyPG.check(ctx, func(ctx context.Context) error {
		if s.m == nil || s.m.pg == nil {
			return errNoPostgres
		}
		return s.m.pg.PingContext(ctx)
	})
	if connected {
		return diagCheck("database", diagOK, "connected", "")
	}
	return diagCheck("database", diagError, "PostgreSQL is not reachable", "configure_postgres")
}

// sandboxOff reports the degraded local-execution mode. An empty mode means
// required: ModeFromEnv maps unset/empty to ModeRequired before the server sees
// it, so only an explicit "off" turns the sandbox off.
func (s *Server) sandboxOff() bool {
	return s.sandboxMode == sandbox.ModeOff
}

func (s *Server) diagSandboxMode() diagnosticCheck {
	if s.sandboxOff() {
		return diagCheck("sandbox_mode", diagWarn, "off (degraded: agent commands run on the panel container)", "enable_sandbox")
	}
	return diagCheck("sandbox_mode", diagOK, "required", "")
}

func (s *Server) diagSandboxRunner(ctx context.Context) diagnosticCheck {
	if s.sandboxOff() {
		return diagCheck("sandbox_runner", diagSkip, "sandbox is off", "")
	}
	if s.sandboxClient == nil {
		return diagCheck("sandbox_runner", diagError, "runner client is not configured", "configure_runner")
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(hctx)
	backend := h.Backend
	if backend == "" {
		backend = "docker" // an older runner reports no backend
	}
	switch {
	case errors.Is(err, sandbox.ErrUnauthorized):
		return diagCheck("sandbox_runner", diagError, "runner rejected the token", "check_runner_token")
	case errors.Is(err, sandbox.ErrDockerUnavailable) && backend == "kubernetes":
		return diagCheck("sandbox_runner", diagError, "runner cannot reach the Kubernetes API", "check_kubernetes_api")
	case errors.Is(err, sandbox.ErrDockerUnavailable):
		return diagCheck("sandbox_runner", diagError, "runner cannot reach the Docker socket", "fix_docker_socket")
	case err != nil:
		return diagCheck("sandbox_runner", diagError, "runner unreachable", "start_runner")
	case !h.Docker && backend == "kubernetes":
		return diagCheck("sandbox_runner", diagError, "runner cannot reach the Kubernetes API", "check_kubernetes_api")
	case !h.Docker:
		return diagCheck("sandbox_runner", diagError, "runner cannot reach the Docker socket", "fix_docker_socket")
	case !h.OK:
		return diagCheck("sandbox_runner", diagError, "runner unreachable", "start_runner")
	}
	version := h.Version
	if version == "" {
		version = "unknown"
	}
	return diagCheck("sandbox_runner", diagOK, fmt.Sprintf("runner %s, %d workers, %s ok", version, h.Workers, backend), "")
}

func (s *Server) diagLLM() diagnosticCheck {
	if s.engine == nil || !s.engine.Ready() {
		return diagCheck("llm", diagError, "no LLM provider is configured", "configure_llm")
	}
	s.cfgMu.Lock()
	prof := s.llmProf
	s.cfgMu.Unlock()
	if prof == "" {
		return diagCheck("llm", diagOK, "configured", "")
	}
	return diagCheck("llm", diagOK, "configured ("+prof+")", "")
}

func (s *Server) diagSecretKey() diagnosticCheck {
	switch db.SecretKeySource(config.KeyDir()) {
	case "env":
		return diagCheck("secret_key", diagOK, "ARTEX_SECRET_KEY (environment)", "")
	case "file":
		return diagCheck("secret_key", diagOK, "keys/secret.key", "")
	}
	return diagCheck("secret_key", diagError, "no at-rest key available", "restore_secret_key")
}

// The data-dir probe creates a temp file, so its verdict is cached: the endpoint
// runs on every page load and must not write to the data dir each time. One
// probe per TTL per directory, single-flight so concurrent requests share it.
var diagnosticsProbeTTL = 60 * time.Second

// diagnosticsProbe runs the write probe; a test replaces it to count calls.
var diagnosticsProbe = func(dir string) error {
	f, err := os.CreateTemp(dir, ".artex-diag-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Remove(name)
}

var dataDirProbe diagnosticsProbeCache

type diagnosticsProbeCache struct {
	mu       sync.Mutex
	dir      string
	checked  time.Time
	writable bool
	pending  chan struct{}
}

func (p *diagnosticsProbeCache) check(ctx context.Context, dir string) bool {
	p.mu.Lock()
	for {
		if p.dir == dir && !p.checked.IsZero() && time.Since(p.checked) < diagnosticsProbeTTL {
			ok := p.writable
			p.mu.Unlock()
			return ok
		}
		if p.pending == nil {
			break
		}
		done := p.pending
		p.mu.Unlock()
		select {
		case <-done:
		case <-ctx.Done():
			return false
		}
		p.mu.Lock()
	}

	done := make(chan struct{})
	p.pending, p.dir = done, dir
	// A new probe starts: the previous verdict belongs to the old directory (or
	// an expired probe), so a concurrent caller must wait instead of reading it.
	p.checked, p.writable = time.Time{}, false
	p.mu.Unlock()

	err := diagnosticsProbe(dir)
	if err != nil {
		log.Printf("[diagnostics] data directory %s is not writable: %v", dir, err)
	}

	p.mu.Lock()
	p.writable, p.checked = err == nil, time.Now()
	p.pending = nil
	close(done)
	ok := p.writable
	p.mu.Unlock()
	return ok
}

// resetDiagnosticsProbeCache drops the cached verdict; tests use it.
func resetDiagnosticsProbeCache() {
	dataDirProbe.mu.Lock()
	dataDirProbe.dir, dataDirProbe.checked, dataDirProbe.writable, dataDirProbe.pending = "", time.Time{}, false, nil
	dataDirProbe.mu.Unlock()
}

func (s *Server) diagDataDir(ctx context.Context) diagnosticCheck {
	if s.m == nil || s.m.dir == "" {
		return diagCheck("data_dir", diagSkip, "no data directory configured", "")
	}
	if !dataDirProbe.check(ctx, s.m.dir) {
		// The real error names host paths; it stays in the server log.
		return diagCheck("data_dir", diagError, "not writable", "fix_data_dir_permissions")
	}
	return diagCheck("data_dir", diagOK, "writable", "")
}

func (s *Server) diagEgressAudit() diagnosticCheck {
	if s.sandboxOff() {
		return diagCheck("egress_audit", diagSkip, "sandbox is off", "")
	}
	if s.m == nil || s.m.dir == "" {
		return diagCheck("egress_audit", diagWarn, "absent (the egress proxy creates it on first sandbox egress)", "check_audit_mount")
	}
	path := filepath.Join(s.m.dir, "egress-audit")
	fi, err := os.Stat(path)
	switch {
	case err == nil && !fi.IsDir():
		return diagCheck("egress_audit", diagError, "exists but is not a directory", "remove_audit_conflict")
	case err == nil:
		return diagCheck("egress_audit", diagOK, "present", "")
	case errors.Is(err, os.ErrNotExist):
		return diagCheck("egress_audit", diagWarn, "absent (the egress proxy creates it on first sandbox egress)", "check_audit_mount")
	}
	// The real error names host paths; it stays in the server log.
	log.Printf("[diagnostics] egress audit path %s: %v", path, err)
	return diagCheck("egress_audit", diagError, "not accessible", "check_audit_mount")
}
