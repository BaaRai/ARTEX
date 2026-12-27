package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// Draft tasks (issue #1590). A draft is a real task row in the pre-run 'draft'
// state: it is listed and editable, and nothing of it runs. Two endpoints own
// the state: PATCH edits the draft, POST .../start promotes it and launches it
// through the same path a normal create uses. Everything else in the server
// that treats a non-terminal task as live checks isDraftStatus first.

const maxTaskDraftRequestSize = 64 << 10

// isDraftStatus reports whether a persisted task status is the pre-run draft state.
func isDraftStatus(status string) bool { return db.IsDraft(status) }

// updateTaskDraft edits the fields a draft may still change. The description and
// goal are immutable on a started task, which is why this is a separate endpoint
// and not part of PATCH /api/tasks/{id}.
func (s *Server) updateTaskDraft(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	t, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if !isDraftStatus(t.lifecycleSnapshot().Status) {
		writeErr(w, http.StatusConflict, "task is not a draft")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskDraftRequestSize)
	var request struct {
		Name           *string `json:"name"`
		Description    *string `json:"description"`
		Goal           *string `json:"goal"`
		TimeoutSeconds *int    `json:"timeout_seconds"`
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
	if request.Name == nil && request.Description == nil && request.Goal == nil && request.TimeoutSeconds == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, description, goal or timeout_seconds must be provided")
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
	if request.Description != nil {
		description := strings.TrimSpace(*request.Description)
		if description == "" {
			writeErr(w, http.StatusBadRequest, "task description cannot be empty")
			return
		}
		request.Description = &description
	}
	if request.Goal != nil {
		goal := strings.TrimSpace(*request.Goal)
		request.Goal = &goal
	}
	if request.TimeoutSeconds != nil && *request.TimeoutSeconds < 0 {
		zero := 0
		request.TimeoutSeconds = &zero
	}
	updated, err := s.m.UpdateTaskDraft(taskID, db.TaskDraftPatch{
		Name:           request.Name,
		Description:    request.Description,
		Goal:           request.Goal,
		TimeoutSeconds: request.TimeoutSeconds,
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if updated == nil {
		// Lost the race with a start (or the task was deleted between the read
		// above and the guarded UPDATE): report the state, change nothing.
		writeErr(w, http.StatusConflict, "task is not a draft")
		return
	}
	writeJSON(w, http.StatusOK, taskDTO(updated, s.resolvedTaskStatus(updated)))
}

// startTaskDraft validates a draft and starts it exactly like a normal create:
// the same goal gate, the same sandbox check, the same initial scope seed and
// the same launchTask. The draft -> created transition is one guarded statement,
// so two starts cannot both launch the task.
func (s *Server) startTaskDraft(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	t, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if !isDraftStatus(lifecycle.Status) {
		writeErr(w, http.StatusConflict, "task is not a draft")
		return
	}
	// Everything a create validates before launching is validated here instead:
	// a draft exists precisely so the goal can be incomplete while it is written.
	if err := goalGateCheck(lifecycle.Goal); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkSandboxReady(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	started, err := s.m.StartTaskDraft(taskID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if started == nil {
		writeErr(w, http.StatusConflict, "task is not a draft")
		return
	}
	log.Printf("[task] started draft task #%s description=%q goal=%q", started.ID, started.Description, started.Goal)
	s.seedInitialOperatorScope(started, started.Goal, len(started.CompanyIDs) > 0)
	// A draft starts without the seed intent, and the goal decomposition follows
	// the task mode the way a create does when the request says nothing.
	s.launchTask(started, started.Description+" "+started.Goal, false, started.ctf())
	writeJSON(w, http.StatusOK, taskDTO(started, s.resolvedTaskStatus(started)))
}
