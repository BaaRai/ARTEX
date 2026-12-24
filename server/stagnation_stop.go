package server

import (
	"context"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// Stagnation stop (issue #2055). A task's timeout only knows wall clock, so a
// run can keep spending long after its last finding. The policy lives on the
// task (db.StagnationPolicy); this file evaluates it on a timer and ends the
// task when it fires, recording what was measured and what the limit was.
//
// This is not the traffic frontier stagnation in server/stagnation.go: that one
// warns a planner about a direction it has already exhausted, this one ends the
// task's run.

// stagnationStopCheckInterval is how often the policy is evaluated. Thresholds
// are hours or hundreds of thousands of tokens, so five minutes is well inside
// the margin and costs one aggregate query per task with the policy on.
const stagnationStopCheckInterval = 5 * time.Minute

// runStagnationStopWatch evaluates the policy until ctx ends. The first check
// runs immediately, so a restart does not leave a quiet task running for a full
// interval before anyone looks at it.
func (s *Server) runStagnationStopWatch(ctx context.Context) {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	ticker := time.NewTicker(stagnationStopCheckInterval)
	defer ticker.Stop()
	s.checkStagnationStop(time.Now())
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.checkStagnationStop(now)
		}
	}
}

// checkStagnationStop evaluates every task that has the policy on. A draft and a
// terminal task have nothing to stop and are skipped before any query.
func (s *Server) checkStagnationStop(now time.Time) {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if isTerminalStatus(lifecycle.Status) || isDraftStatus(lifecycle.Status) {
			continue
		}
		policy := db.NormalizeStagnationPolicy(db.StagnationPolicy{
			Enabled:        lifecycle.StagnationStop,
			QuietMinutes:   lifecycle.StagnationQuietMinutes,
			MaxInputTokens: lifecycle.StagnationMaxInputTokens,
		})
		if !policy.Enabled {
			continue
		}
		id, err := strconv.ParseInt(task.ID, 10, 64)
		if err != nil || id <= 0 {
			continue
		}
		sample, err := s.m.PG().TaskStagnationSample(id)
		if err != nil {
			log.Printf("[stagnation-stop] task %s sample: %v", task.ID, err)
			continue
		}
		verdict := db.EvaluateStagnation(policy, sample, now)
		if !verdict.Stop {
			continue
		}
		s.stopStagnantTask(task, id, verdict.Reason)
	}
}

// stopStagnantTask ends one task. The database transition is the guard: only a
// task that is still non-terminal is stopped, so a task that finished, failed or
// timed out since the sample keeps its own record. The engine pause stops the
// workers already running, and the activity entry is what an operator reads to
// know why the task ended.
func (s *Server) stopStagnantTask(task *Task, id int64, reason string) {
	won, err := s.m.PG().StopTaskForStagnation(id)
	if err != nil {
		log.Printf("[stagnation-stop] task %s stop: %v", task.ID, err)
		return
	}
	if !won {
		return
	}
	s.engine.Pause(task.ID, agent.Causef("stagnation_stop", "The task was stopped by its stagnation policy", "%s", reason))
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Status = "done"
		if state.CompletedAt == 0 {
			state.CompletedAt = time.Now().Unix()
		}
	})
	s.engine.emitActivity(task, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: "Stopped by the stagnation policy: " + reason,
	})
	log.Printf("[stagnation-stop] task %s stopped: %s", task.ID, reason)
	go s.reconcileConcurrency()
}

// updateTaskStagnationStopPolicy is PUT /api/tasks/{id}/stagnation. The policy
// is off unless the body turns it on, and an enabled policy with no threshold is
// stored as off rather than as "stop at the next check".
func (s *Server) updateTaskStagnationStopPolicy(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	t, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		writeErr(w, http.StatusConflict, "a finished task has no run left for the stagnation policy to stop")
		return
	}
	var request struct {
		Enabled        *bool  `json:"enabled"`
		QuietMinutes   *int   `json:"quiet_minutes"`
		MaxInputTokens *int64 `json:"max_input_tokens"`
	}
	if err := decode(w, r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	lifecycle := t.lifecycleSnapshot()
	policy := db.StagnationPolicy{
		Enabled:        request.Enabled != nil && *request.Enabled,
		QuietMinutes:   lifecycle.StagnationQuietMinutes,
		MaxInputTokens: lifecycle.StagnationMaxInputTokens,
	}
	if request.QuietMinutes != nil {
		policy.QuietMinutes = *request.QuietMinutes
	}
	if request.MaxInputTokens != nil {
		policy.MaxInputTokens = *request.MaxInputTokens
	}
	policy = db.NormalizeStagnationPolicy(policy)
	updated, err := s.m.SetStagnationPolicy(taskID, policy)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, http.StatusConflict, "task is finished or gone")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(updated, s.resolvedTaskStatus(updated)))
}
