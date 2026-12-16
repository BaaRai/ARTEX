package server

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
)

const (
	maxTaskNameRunes = 200
	// judge_policy allows intercept.PolicyRuneLimit runes; a rune is up to 4
	// UTF-8 bytes and JSON escaping can grow a policy further, so the body
	// limit leaves room for the largest valid policy plus the other fields.
	maxTaskMetadataRequestSize = 64 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name          *string `json:"name"`
		Pinned        *bool   `json:"pinned"`
		PlanQuietMode *bool   `json:"plan_quiet_mode"`
		TargetGate    *bool   `json:"target_gate"`
		Turbo         *bool   `json:"turbo"`
		JudgePolicy   *string `json:"judge_policy"`
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil && request.Turbo == nil && request.JudgePolicy == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode, target_gate, turbo or judge_policy must be provided")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	if request.JudgePolicy != nil {
		policy := strings.TrimSpace(*request.JudgePolicy)
		if utf8.RuneCountInString(policy) > intercept.PolicyRuneLimit {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("judge_policy must be at most %d characters", intercept.PolicyRuneLimit))
			return
		}
		request.JudgePolicy = &policy
	}
	patch := db.TaskPatch{Name: request.Name, Pinned: request.Pinned, PlanQuietMode: request.PlanQuietMode, TargetGate: request.TargetGate, Turbo: request.Turbo, JudgePolicy: request.JudgePolicy}
	if patch.TargetGate != nil || patch.Turbo != nil {
		patch.ChangedBy = s.approver(r)
		patch.ClientIP = clientIP(r, s.trustedProxies)
	}
	task, err := s.m.UpdateTaskMetadata(taskID, patch)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}
