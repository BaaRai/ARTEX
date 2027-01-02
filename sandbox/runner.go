package sandbox

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/landlock"
)

// Backend is the container lifecycle backend used by RunnerServer (DockerBackend in production,
// fake backend in unit tests).
type Backend interface {
	Ping(ctx context.Context) error
	Recover(ctx context.Context) (int, error)
	WorkerCount() int
	Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error)
	CancelExec(ctx context.Context, taskID, execID string) error
	Kill(ctx context.Context, taskID string) error
	Delete(ctx context.Context, taskID string) error
}

// RunnerServer implements the pinned HTTP API from CONTRACT.md §3.
type RunnerServer struct {
	token   string
	version string
	backend Backend
	mux     *http.ServeMux
}

// NewRunnerServer builds an authenticated RunnerServer. Empty token is refused,
// and so is one that nothing expanded (CheckRunnerToken).
func NewRunnerServer(token, version string, backend Backend) (*RunnerServer, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("ARTEX_RUNNER_TOKEN is required")
	}
	if err := CheckRunnerToken(token); err != nil {
		return nil, err
	}
	if version == "" {
		version = "dev"
	}
	rs := &RunnerServer{
		token:   token,
		version: version,
		backend: backend,
		mux:     http.NewServeMux(),
	}
	rs.mux.HandleFunc("POST /v1/tasks/{id}/mcp", rs.withAuth(rs.handleMCP))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/egress-dial", rs.withAuth(rs.handleEgressDial))
	rs.mux.HandleFunc("GET /v1/health", rs.withAuth(rs.handleHealth))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec", rs.withAuth(rs.handleExec))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec-heavy", rs.withAuth(rs.handleExecHeavy))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec/{exec_id}/cancel", rs.withAuth(rs.handleCancelExec))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/kill", rs.withAuth(rs.handleKill))
	rs.mux.HandleFunc("DELETE /v1/tasks/{id}", rs.withAuth(rs.handleDelete))
	rs.mux.HandleFunc("DELETE /v1/tasks/{id}/idle", rs.withAuth(rs.handleDeleteIdle))
	rs.mux.HandleFunc("PUT /v1/egress-upstream-proxy", rs.withAuth(rs.handleEgressUpstream))
	return rs, nil
}

// egressUpstreamSetter is implemented by the Docker backend. The Kubernetes
// backend does not: a task pod has no egress proxy to send through.
type egressUpstreamSetter interface {
	SetEgressUpstreamProxy(ctx context.Context, raw string) error
	RestoreStartupEgressUpstream(ctx context.Context) error
}

// maxEgressUpstreamBody bounds the request body of the egress upstream endpoint.
// The payload is one proxy URL and one boolean; anything larger is not a valid
// request, and reading it would only waste memory.
const maxEgressUpstreamBody = 4096

// handleEgressUpstream replaces the proxy task egress uses, or restores the
// value the runner started with. The answer never includes the proxy URL.
func (rs *RunnerServer) handleEgressUpstream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy          string `json:"proxy"`
		RestoreStartup bool   `json:"restore_startup"`
	}
	// A payload that is not exactly one object with an explicit intent is
	// rejected before anything is changed: an empty body, a bare `{}`, trailing
	// data after the object and an oversized body all used to answer 200, and
	// some of them still cleared the upstream.
	//
	// MaxBytesReader, not LimitReader: LimitReader turns an overflow into a clean
	// EOF, so an oversized body would decode and apply, and its tail would never
	// be seen by the trailing-data check.
	body := http.MaxBytesReader(w, r.Body, maxEgressUpstreamBody)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid egress upstream request")
		return
	}
	// Trailing data means the caller sent more than the one object this endpoint
	// accepts; reading it back is the only way to tell, since Decode stops at the
	// end of the first value.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		writeRunnerErr(w, http.StatusBadRequest, "invalid egress upstream request")
		return
	}
	if req.RestoreStartup && strings.TrimSpace(req.Proxy) != "" {
		writeRunnerErr(w, http.StatusBadRequest, "invalid egress upstream request")
		return
	}
	if !req.RestoreStartup && strings.TrimSpace(req.Proxy) == "" {
		// Clearing the upstream has its own intent: restore_startup with an empty
		// startup value. An empty proxy here is an omission, not a request.
		writeRunnerErr(w, http.StatusBadRequest, "invalid egress upstream request")
		return
	}
	setter, ok := rs.backend.(egressUpstreamSetter)
	if !ok {
		writeRunnerErr(w, http.StatusConflict, "this runner backend cannot change the egress upstream proxy")
		return
	}
	var err error
	if req.RestoreStartup {
		err = setter.RestoreStartupEgressUpstream(r.Context())
	} else {
		err = setter.SetEgressUpstreamProxy(r.Context(), req.Proxy)
	}
	if err != nil {
		// The value is already active for new proxies; only the removal of an
		// old task proxy failed, which a retry can finish.
		if errors.Is(err, errEgressRemovalPending) {
			log.Printf("[runner] egress upstream updated, but an old task proxy could not be removed")
			writeRunnerErr(w, http.StatusServiceUnavailable, "the egress upstream proxy was saved, but an old task proxy could not be removed")
			return
		}
		log.Printf("[runner] egress upstream proxy was not applied")
		writeRunnerErr(w, http.StatusBadRequest, "the egress upstream proxy was not applied")
		return
	}
	writeRunnerJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// Handler returns the HTTP handler for artex-runner.
func (rs *RunnerServer) Handler() http.Handler { return rs.mux }

func parseBearerToken(header string) string {
	scheme, rest, ok := strings.Cut(strings.TrimSpace(header), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(rest)
}

func (rs *RunnerServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := parseBearerToken(r.Header.Get("Authorization"))
		if got == "" {
			writeRunnerErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(rs.token)) != 1 {
			writeRunnerErr(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next(w, r)
	}
}

// Advertise generations only for backends that check them under the same
// lifecycle lock used for deletion.
type idleReaper interface {
	taskInventory() ([]string, map[string]string, bool)
	deleteTask(ctx context.Context, taskID, generation string) error
}

type taskIDLister interface {
	TaskIDs() []string
}

type workerMemoryProfilesReporter interface {
	WorkerMemoryProfiles() (standardMiB, heavyMiB int64)
}

// landlockManifest describes the base policy in this build. It contains no
// task data and remains available when the backend reports no policy mode.
func landlockManifest() []PolicyPath {
	entries := landlock.WorkerPolicy().Manifest()
	out := make([]PolicyPath, 0, len(entries))
	for _, e := range entries {
		out = append(out, PolicyPath{Path: e.Path, Explicit: e.Explicit.String(), Effective: e.Effective.String()})
	}
	return out
}

// healthNeverCIDRsTimeout bounds the best-effort infrastructure CIDR lookup
// during GET /v1/health so a stalled Docker /networks call cannot exhaust the
// caller's health deadline.
const healthNeverCIDRsTimeout = 500 * time.Millisecond

func healthMetadataContext(parent context.Context, maxWait time.Duration) (context.Context, context.CancelFunc) {
	timeout := maxWait
	if deadline, ok := parent.Deadline(); ok {
		rem := time.Until(deadline)
		if rem <= 0 {
			return context.WithTimeout(parent, 0)
		}
		if half := rem / 2; half < timeout {
			timeout = half
		}
	}
	return context.WithTimeout(parent, timeout)
}

func (rs *RunnerServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	dockerOK := rs.backend != nil && rs.backend.Ping(r.Context()) == nil
	workers := 0
	var taskIDs []string
	var generations map[string]string
	var inventoryStatus string
	if b, ok := rs.backend.(idleReaper); ok {
		var recovered bool
		taskIDs, generations, recovered = b.taskInventory()
		inventoryStatus = InventoryIncomplete
		if recovered {
			inventoryStatus = InventoryComplete
		}
		workers = len(taskIDs)
	} else if rs.backend != nil {
		workers = rs.backend.WorkerCount()
		if lister, ok := rs.backend.(taskIDLister); ok {
			taskIDs = lister.TaskIDs()
		}
	}
	resp := HealthResponse{
		OK:              dockerOK,
		Docker:          dockerOK,
		Workers:         workers,
		TaskIDs:         taskIDs,
		TaskGenerations: generations,
		InventoryStatus: inventoryStatus,
		Version:         rs.version,
		LandlockABI:     landlock.ABI(),
	}
	if reporter, ok := rs.backend.(interface{ MemorySnapshot() *DockerMemorySnapshot }); dockerOK && ok {
		resp.Memory = reporter.MemorySnapshot()
	}
	// Older panels render the full 409 body as a task error.
	if dockerOK || r.URL.Query().Get("details") == "1" {
		resp.LandlockPaths = landlockManifest()
	}
	if reporter, ok := rs.backend.(interface{ LandlockMode() string }); ok {
		resp.LandlockMode = reporter.LandlockMode()
	}
	if reporter, ok := rs.backend.(workerMemoryProfilesReporter); ok {
		standard, heavy := reporter.WorkerMemoryProfiles()
		if standard > 0 {
			resp.WorkerMemoryProfiles = &WorkerMemoryProfilesHealth{StandardMiB: standard, HeavyMiB: heavy, HeavyEnabled: heavy > 0}
		}
	}
	if reporter, ok := rs.backend.(interface{ EgressUpstreamProxyConfigured() bool }); ok {
		resp.EgressUpstreamProxyConfigured = reporter.EgressUpstreamProxyConfigured()
	}
	if dockerOK {
		if reporter, ok := rs.backend.(interface {
			InfrastructureNeverCIDRs(context.Context) ([]string, error)
		}); ok {
			neverCtx, cancel := healthMetadataContext(r.Context(), healthNeverCIDRsTimeout)
			cidrs, err := reporter.InfrastructureNeverCIDRs(neverCtx)
			cancel()
			if err != nil {
				resp.NeverCIDRs = nil
				resp.NeverCIDRsUnavailable = true
			} else {
				resp.NeverCIDRs = cidrs
			}
		}
	}
	if !dockerOK {
		writeRunnerJSON(w, http.StatusConflict, resp)
		return
	}
	writeRunnerJSON(w, http.StatusOK, resp)
}

func (rs *RunnerServer) handleExec(w http.ResponseWriter, r *http.Request) {
	rs.handleExecFor(w, r, false)
}

func (rs *RunnerServer) handleExecHeavy(w http.ResponseWriter, r *http.Request) {
	rs.handleExecFor(w, r, true)
}

func (rs *RunnerServer) handleExecFor(w http.ResponseWriter, r *http.Request, heavyRoute bool) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req ExecRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if err := ValidateExecRequest(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if heavyRoute && req.WorkerMemoryProfile != WorkerMemoryProfileHeavy {
		writeRunnerErr(w, http.StatusBadRequest, "exec-heavy requires worker_memory_profile=heavy")
		return
	}
	if !heavyRoute && req.WorkerMemoryProfile == WorkerMemoryProfileHeavy {
		writeRunnerErr(w, http.StatusBadRequest, "heavy worker memory profile requires /exec-heavy")
		return
	}
	if d := req.droppedScope; len(d) > 0 {
		if len(d) > 20 {
			d = append(d[:20:20], fmt.Sprintf("... %d more", len(req.droppedScope)-20))
		}
		log.Printf("[runner] task %s: dropped %d invalid scope entries: %q", taskID, len(req.droppedScope), d)
	}
	res, err := rs.backend.Exec(r.Context(), taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

func (rs *RunnerServer) handleEgressDial(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var req EgressDialRequest
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	if dec.Decode(new(any)) != io.EOF {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: trailing data")
		return
	}
	scope := ExecRequest{
		Argv:         []string{"true"},
		ScopeDomains: req.ScopeDomains,
		ScopeCIDRs:   req.ScopeCIDRs,
		DenyRules:    req.DenyRules,
		Capture:      req.Capture,
	}
	if err := ValidateExecRequest(&scope); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if d := scope.droppedScope; len(d) > 0 {
		if len(d) > 20 {
			d = append(d[:20:20], fmt.Sprintf("... %d more", len(scope.droppedScope)-20))
		}
		log.Printf("[runner] task %s egress-dial: dropped %d invalid scope entries: %q", taskID, len(scope.droppedScope), d)
	}
	req.ScopeDomains = scope.ScopeDomains
	req.ScopeCIDRs = scope.ScopeCIDRs
	req.DenyRules = scope.DenyRules
	req.Capture = scope.Capture
	b, ok := rs.backend.(EgressDialRunner)
	if !ok {
		writeRunnerErr(w, http.StatusBadRequest, "panel egress dial is not supported by this backend")
		return
	}
	res, err := b.EnsureEgressDial(r.Context(), taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
}

func (rs *RunnerServer) handleCancelExec(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	execID := r.PathValue("exec_id")
	if err := ValidateExecID(execID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.CancelExec(r.Context(), taskID, execID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, CancelExecResponse{Canceled: true})
}

func (rs *RunnerServer) handleKill(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Kill(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, KillResponse{Killed: true})
}

// A distinct route prevents an older runner from ignoring the precondition
// and falling back to an unconditional task delete.
func (rs *RunnerServer) handleDeleteIdle(w http.ResponseWriter, r *http.Request) {
	id, generation := r.PathValue("id"), r.URL.Query().Get("generation")
	b, ok := rs.backend.(idleReaper)
	if !ok || generation == "" || ValidateTaskID(id) != nil {
		writeRunnerErr(w, http.StatusBadRequest, "idle cleanup requires a task and generation")
		return
	}
	if err := b.deleteTask(r.Context(), id, generation); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, DeleteResponse{Deleted: true})
}

func (rs *RunnerServer) handleDelete(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if err := ValidateTaskID(taskID); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := rs.backend.Delete(r.Context(), taskID); err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, DeleteResponse{Deleted: true})
}

func (rs *RunnerServer) writeBackendErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrWorkerReplaced):
		// Its own status, so that the panel does not read a healthy runner's
		// answer as an outage. A panel that does not know it reads it as before.
		writeRunnerErr(w, http.StatusGone, err.Error())
	case errors.Is(err, ErrBadRequest):
		writeRunnerErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, ErrNotFound):
		writeRunnerErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, ErrDockerUnavailable):
		writeRunnerErr(w, http.StatusConflict, err.Error())
	default:
		log.Printf("[runner] backend error: %v", err)
		writeRunnerErr(w, http.StatusInternalServerError, fmt.Sprintf("runner error: %v", err))
	}
}

func writeRunnerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeRunnerErr(w http.ResponseWriter, code int, msg string) {
	writeRunnerJSON(w, code, map[string]string{"error": msg})
}
