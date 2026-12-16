package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
)

// EmergencyStop engages the global operator kill switch (spec P0.2): it latches
// the engine so no task plans, admits work, or resumes, then stops every task.
// It returns the task ids it acted on and, separately, the ids whose pause could
// NOT be persisted (keyed to the error): those were stopped in memory but a
// restart could revive them, so the caller must surface them and the operator
// must retry. Reusing the named AbortEmergencyStop cause lets the activity trace
// identify the initiating control path.
//
// The work is done in two passes on purpose: pass one quiesces EVERY task up
// front (pause barrier + cancel the in-flight run + cancel the main-agent chat
// turn), and only then does pass two spend time on per-task sandbox teardown and
// pause persistence — so a later task cannot keep executing while an earlier
// task's sandbox is still being torn down.
func (e *Engine) EmergencyStop() (stopped []string, persistFailed map[string]string) {
	e.emergencyStop.Store(true)
	if e.m == nil {
		return nil, nil
	}
	ids := e.m.AllTaskIDs()
	persistFailed = map[string]string{}
	for _, id := range ids { // pass 1: quiesce everything first
		e.pauseBarrier(id, agent.AbortEmergencyStop)
		if e.cancelChat != nil {
			e.cancelChat(id, agent.AbortEmergencyStop)
		}
	}
	for _, id := range ids { // pass 2: teardown + persist
		e.killTaskExecEnv(id)
		if err := e.m.ApplyTaskPause(id); err != nil {
			persistFailed[id] = err.Error()
		}
	}
	return ids, persistFailed
}

// EmergencyStopTask forces a single task to stop immediately (cancel run + chat +
// sandbox teardown) and persists the pause, without engaging the global latch.
// It returns a non-nil error when the in-memory stop succeeded but the pause
// could not be persisted — the stop is then not durable and must be retried.
func (e *Engine) EmergencyStopTask(id string) error {
	return e.emergencyStopTask(id, agent.AbortEmergencyStop)
}

// emergencyStopTask stops one task with a specific cancellation cause (operator
// emergency stop, or target-health auto-suspend). It cancels the in-flight run
// and the main-agent chat turn, tears down the execution environment, and
// persists the pause, returning any persistence error so the caller can tell a
// durable stop from an in-memory-only one.
func (e *Engine) emergencyStopTask(id string, cause error) error {
	e.pauseBarrier(id, cause)
	if e.cancelChat != nil {
		e.cancelChat(id, cause)
	}
	e.killTaskExecEnv(id)
	if e.m != nil {
		return e.m.ApplyTaskPause(id)
	}
	return nil
}

// ClearEmergencyStop releases the global latch. Affected tasks stay paused; the
// operator resumes them explicitly.
func (e *Engine) ClearEmergencyStop() { e.emergencyStop.Store(false) }

// EmergencyStopEngaged reports whether the global latch is set.
func (e *Engine) EmergencyStopEngaged() bool { return e.emergencyStop.Load() }

// AllTaskIDs returns the ids of all in-memory tasks.
func (m *Manager) AllTaskIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.tasks))
	for id := range m.tasks {
		ids = append(ids, id)
	}
	return ids
}

// emergencyStopGlobal serves POST /api/estop (engage) and GET /api/estop (status).
func (s *Server) emergencyStopGlobal(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeErr(w, 503, "engine unavailable")
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 200, map[string]any{"engaged": s.engine.EmergencyStopEngaged()})
		return
	}
	ids, persistFailed := s.engine.EmergencyStop()
	resp := map[string]any{"engaged": true, "stopped_tasks": ids, "count": len(ids)}
	if len(persistFailed) > 0 {
		// Honest reporting: the latch is engaged and these tasks are stopped in
		// memory, but their pause did not persist, so a restart could resume
		// them. Surface them so the operator retries rather than assuming durable.
		resp["persist_failed"] = persistFailed
		resp["warning"] = "stopped in memory but the pause could not be persisted for some tasks; a restart may resume them — retry the stop"
	}
	writeJSON(w, 200, resp)
}

// emergencyStopClear serves POST /api/estop/clear.
func (s *Server) emergencyStopClear(w http.ResponseWriter, _ *http.Request) {
	if s.engine == nil {
		writeErr(w, 503, "engine unavailable")
		return
	}
	s.engine.ClearEmergencyStop()
	writeJSON(w, 200, map[string]any{"engaged": false})
}

// taskEmergencyStop serves POST /api/tasks/{id}/estop (per-assessment stop).
func (s *Server) taskEmergencyStop(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeErr(w, 503, "engine unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(i64s(id)); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if err := s.engine.EmergencyStopTask(i64s(id)); err != nil {
		// Stopped in memory, but the pause did not persist: not durable. Report it
		// as such so the caller retries instead of trusting the stop.
		writeJSON(w, 500, map[string]any{"task_id": id, "stopped": true, "persisted": false,
			"error": "task stopped in memory but the pause could not be persisted — retry to make it durable: " + err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "stopped": true, "persisted": true})
}
