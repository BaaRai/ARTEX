package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/agent"
)

// EmergencyStop engages the global operator kill switch (spec P0.2): it latches
// the engine so no task plans or resumes, then cancels every in-flight run and
// tears down every sandbox worker, leaving all affected tasks paused. It returns
// the task ids it acted on. Reusing e.pause gives the same cancel + sandbox-kill
// path as a user pause, with AbortEmergencyStop attached to the cancellation so
// the activity trace names the initiating control path.
func (e *Engine) EmergencyStop() []string {
	e.emergencyStop.Store(true)
	if e.m == nil {
		return nil
	}
	ids := e.m.AllTaskIDs()
	for _, id := range ids {
		e.pause(id, agent.AbortEmergencyStop) // cancel exec + kill sandbox container
		_ = e.m.ApplyTaskPause(id)            // persist the pause (no-op if terminal/already paused)
	}
	return ids
}

// EmergencyStopTask forces a single task to stop immediately (cancel + sandbox
// teardown) and persists the pause, without engaging the global latch. Used for
// a per-assessment emergency stop.
func (e *Engine) EmergencyStopTask(id string) {
	e.emergencyStopTask(id, agent.AbortEmergencyStop)
}

// emergencyStopTask stops one task with a specific cancellation cause (operator
// emergency stop, or target-health auto-suspend).
func (e *Engine) emergencyStopTask(id string, cause error) {
	e.pause(id, cause)
	if e.m != nil {
		_ = e.m.ApplyTaskPause(id)
	}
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
	ids := s.engine.EmergencyStop()
	writeJSON(w, 200, map[string]any{"engaged": true, "stopped_tasks": ids, "count": len(ids)})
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
	s.engine.EmergencyStopTask(i64s(id))
	writeJSON(w, 200, map[string]any{"task_id": id, "stopped": true})
}
