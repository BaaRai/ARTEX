package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// settingWorkerMemoryLimit stores the administrator's worker memory override
// (issue #1331): a size spec ("4g"), "unlimited", or "" for the runner's boot
// value (ARTEX_WORKER_MEMORY_LIMIT, default 2 GiB). The System settings page
// edits it; the runner applies it to worker containers.
const settingWorkerMemoryLimit = "worker_memory_limit"

// workerMemoryRunnerTimeout bounds one runner configuration call: a PUT may
// rewrite every live worker container, a GET must not outlive a task start.
const workerMemoryRunnerTimeout = 15 * time.Second

// WorkerMemorySettings is the GET/PUT payload of /api/settings/worker-memory.
type WorkerMemorySettings struct {
	// WorkerMemoryLimit is the stored override; "" means the runner's boot
	// value stands.
	WorkerMemoryLimit string `json:"worker_memory_limit"`
	// Runner is the runner's view of the effective limit. Nil when the
	// sandbox mode is off or no runner client is configured.
	Runner *WorkerMemoryRunnerState `json:"runner,omitempty"`
}

// WorkerMemoryRunnerState reports what the runner itself enforces. A push
// that fails (runner down) stores the value and reports the error: the panel
// re-pushes it whenever the runner reports a different effective limit.
// Warnings come from the runner when a live worker could not be rewritten;
// that worker keeps its old limit until it is recreated.
type WorkerMemoryRunnerState struct {
	Reachable         bool     `json:"reachable"`
	WorkerMemoryLimit string   `json:"worker_memory_limit,omitempty"`
	WorkerMemoryBytes int64    `json:"worker_memory_bytes,omitempty"`
	Warnings          []string `json:"warnings,omitempty"`
	Error             string   `json:"error,omitempty"`
}

// getWorkerMemory returns the stored override and the runner's effective
// limit (best effort: an unreachable runner is reported, not fatal).
func (s *Server) getWorkerMemory(w http.ResponseWriter, r *http.Request) {
	stored, _, err := s.m.pg.GetSetting(settingWorkerMemoryLimit)
	if err != nil {
		writeErr(w, 500, "cannot load the worker memory limit")
		return
	}
	writeJSON(w, 200, WorkerMemorySettings{WorkerMemoryLimit: stored, Runner: s.workerMemoryRunnerState(r.Context())})
}

// putWorkerMemory stores the override and pushes it to the runner. The value
// is validated before anything is written, so a bad spec changes nothing.
// Save and push share s.workerMemMu with the sync paths: the stored value
// and the last value pushed to the runner are always written under one lock,
// so a stale sync can never land after a newer save.
func (s *Server) putWorkerMemory(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WorkerMemoryLimit *string `json:"worker_memory_limit"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req) != nil || req.WorkerMemoryLimit == nil {
		writeErr(w, 400, "worker_memory_limit is required (empty resets to the runner's boot default)")
		return
	}
	spec := strings.TrimSpace(*req.WorkerMemoryLimit)
	if spec != "" {
		if _, err := sandbox.ParseWorkerMemoryLimit(spec); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	s.workerMemMu.Lock()
	defer s.workerMemMu.Unlock()
	if err := s.m.pg.SetSetting(settingWorkerMemoryLimit, spec); err != nil {
		writeErr(w, 500, "cannot save the worker memory limit")
		return
	}
	writeJSON(w, 200, WorkerMemorySettings{WorkerMemoryLimit: spec, Runner: s.pushWorkerMemoryLimit(r.Context(), spec)})
}

// workerMemoryRunnerState reads the runner's effective worker memory
// configuration, best effort.
func (s *Server) workerMemoryRunnerState(ctx context.Context) *WorkerMemoryRunnerState {
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, workerMemoryRunnerTimeout)
	defer cancel()
	cfg, err := s.sandboxClient.WorkerMemoryConfig(cctx)
	if err != nil {
		return &WorkerMemoryRunnerState{Error: err.Error()}
	}
	return &WorkerMemoryRunnerState{Reachable: true, WorkerMemoryLimit: cfg.WorkerMemoryLimit, WorkerMemoryBytes: cfg.WorkerMemoryBytes}
}

// pushWorkerMemoryLimit sends the stored spec to the runner ("" resets it to
// its boot value). A push failure does not undo the stored value: the panel
// re-pushes it whenever the runner reports a different effective limit.
// The caller holds s.workerMemMu.
func (s *Server) pushWorkerMemoryLimit(ctx context.Context, spec string) *WorkerMemoryRunnerState {
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, workerMemoryRunnerTimeout)
	defer cancel()
	apply, err := s.sandboxClient.SetWorkerMemoryLimit(cctx, spec)
	if err != nil {
		return &WorkerMemoryRunnerState{Error: err.Error()}
	}
	return &WorkerMemoryRunnerState{
		Reachable:         true,
		WorkerMemoryLimit: apply.WorkerMemoryLimit,
		WorkerMemoryBytes: apply.WorkerMemoryBytes,
		Warnings:          apply.Warnings,
	}
}

// SyncRunnerWorkerMemory re-pushes the stored worker memory override to the
// runner once at panel start: a runner restart falls back to its boot value,
// and the override must not wait for the first task to come back. It is
// best effort and only logs.
func (s *Server) SyncRunnerWorkerMemory(ctx context.Context) {
	s.syncRunnerWorkerMemory(ctx, nil)
}

// syncRunnerWorkerMemory re-pushes the stored override when the runner
// reports a different effective limit. reported nil: the helper fetches the
// runner's configuration itself. A stored "" keeps the runner's boot value,
// so a reset whose push failed is re-applied like any other override.
// Called from checkSandboxReady (task start), the task resume control and
// panel start.
func (s *Server) syncRunnerWorkerMemory(ctx context.Context, reported *sandbox.WorkerMemoryConfig) {
	if s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	s.workerMemMu.Lock()
	defer s.workerMemMu.Unlock()
	stored, ok, err := s.m.pg.GetSetting(settingWorkerMemoryLimit)
	if err != nil || !ok {
		return
	}
	stored = strings.TrimSpace(stored)
	if reported == nil {
		cctx, cancel := context.WithTimeout(ctx, workerMemoryRunnerTimeout)
		cfg, err := s.sandboxClient.WorkerMemoryConfig(cctx)
		cancel()
		if err != nil {
			log.Printf("[sandbox] worker memory sync: runner configuration unreadable: %v", err)
			return
		}
		reported = &cfg
	}
	var desired int64
	if stored == "" {
		// No override stored: the runner's boot value must stand. A runner
		// that drifted from it (a reset whose push failed) is re-reset.
		desired = reported.WorkerMemoryBootBytes
	} else {
		n, err := sandbox.ParseWorkerMemoryLimit(stored)
		if err != nil {
			log.Printf("[sandbox] worker memory sync: stored %q is invalid: %v", stored, err)
			return
		}
		desired = n
	}
	if reported.WorkerMemoryBytes == desired {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, workerMemoryRunnerTimeout)
	apply, err := s.sandboxClient.SetWorkerMemoryLimit(cctx, stored)
	cancel()
	if err != nil {
		log.Printf("[sandbox] worker memory sync: runner reports %d bytes, stored %q; re-push failed: %v", reported.WorkerMemoryBytes, stored, err)
		return
	}
	if len(apply.Warnings) > 0 {
		log.Printf("[sandbox] worker memory sync: re-applied %q to the runner (was %d bytes); %d live worker warning(s): %s",
			stored, reported.WorkerMemoryBytes, len(apply.Warnings), strings.Join(apply.Warnings, "; "))
		return
	}
	log.Printf("[sandbox] worker memory sync: re-applied %q to the runner (was %d bytes)", stored, reported.WorkerMemoryBytes)
}
