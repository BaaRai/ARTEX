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
)

// Backend is the container lifecycle backend used by RunnerServer (DockerBackend in production,
// fake backend in unit tests).
type Backend interface {
	Ping(ctx context.Context) error
	Recover(ctx context.Context) (int, error)
	WorkerCount() int
	Exec(ctx context.Context, taskID string, req ExecRequest) (ExecResponse, error)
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

// NewRunnerServer builds an authenticated RunnerServer. Empty token is refused.
func NewRunnerServer(token, version string, backend Backend) (*RunnerServer, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("ARTEX_RUNNER_TOKEN is required")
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
	rs.mux.HandleFunc("GET /v1/health", rs.withAuth(rs.handleHealth))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/exec", rs.withAuth(rs.handleExec))
	rs.mux.HandleFunc("POST /v1/tasks/{id}/kill", rs.withAuth(rs.handleKill))
	rs.mux.HandleFunc("DELETE /v1/tasks/{id}", rs.withAuth(rs.handleDelete))
	rs.mux.HandleFunc("PUT /v1/panel-egress", rs.withAuth(rs.handlePanelEgressApply))
	rs.mux.HandleFunc("GET /v1/panel-egress", rs.withAuth(rs.handlePanelEgressStatus))
	return rs, nil
}

// Handler returns the HTTP handler for artex-runner.
func (rs *RunnerServer) Handler() http.Handler { return rs.mux }

func (rs *RunnerServer) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") {
			writeRunnerErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		got := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(rs.token)) != 1 {
			writeRunnerErr(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
		next(w, r)
	}
}

func (rs *RunnerServer) handleHealth(w http.ResponseWriter, r *http.Request) {
	dockerOK := rs.backend != nil && rs.backend.Ping(r.Context()) == nil
	workers := 0
	if rs.backend != nil {
		workers = rs.backend.WorkerCount()
	}
	resp := HealthResponse{
		OK:      dockerOK,
		Docker:  dockerOK,
		Workers: workers,
		Version: rs.version,
	}
	if !dockerOK {
		writeRunnerJSON(w, http.StatusConflict, resp)
		return
	}
	writeRunnerJSON(w, http.StatusOK, resp)
}

func (rs *RunnerServer) handleExec(w http.ResponseWriter, r *http.Request) {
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
	res, err := rs.backend.Exec(r.Context(), taskID, req)
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, res)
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

// panelEgress returns the backend as a PanelEgressBackend, or writes 404.
func (rs *RunnerServer) panelEgress(w http.ResponseWriter) (PanelEgressBackend, bool) {
	pe, ok := rs.backend.(PanelEgressBackend)
	if !ok {
		writeRunnerErr(w, http.StatusNotFound, "panel egress is not managed by this runner (ARTEX_RUNNER_BACKEND="+BackendPanelEgress+" is)")
	}
	return pe, ok
}

func (rs *RunnerServer) handlePanelEgressApply(w http.ResponseWriter, r *http.Request) {
	pe, ok := rs.panelEgress(w)
	if !ok {
		return
	}
	var scope PanelEgressScope
	dec := json.NewDecoder(io.LimitReader(r.Body, 4<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&scope); err != nil {
		writeRunnerErr(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	st, err := pe.ApplyPanelEgress(r.Context(), scope)
	if err != nil {
		if errors.Is(err, ErrBadRequest) {
			writeRunnerErr(w, http.StatusBadRequest, err.Error())
			return
		}
		// The scope was accepted but the policy write failed: the previous policy
		// stays in place. Report the state so the panel can show it.
		writeRunnerJSON(w, http.StatusBadGateway, st)
		return
	}
	writeRunnerJSON(w, http.StatusOK, st)
}

func (rs *RunnerServer) handlePanelEgressStatus(w http.ResponseWriter, r *http.Request) {
	if pe, ok := rs.panelEgress(w); ok {
		writeRunnerJSON(w, http.StatusOK, pe.PanelEgressStatus())
	}
}

func (rs *RunnerServer) writeBackendErr(w http.ResponseWriter, err error) {
	switch {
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
