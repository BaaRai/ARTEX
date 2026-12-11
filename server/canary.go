package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// rotateTaskCanary issues a fresh canary token for the task: the capture-proxy
// hook is re-sealed under a new version and reloaded immediately, so from this
// moment only the new token is planted in the target and counts for finding
// marks. Old-token evidence stops matching (rotation semantics, onda 2.1).
func (s *Server) rotateTaskCanary(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	if idStr == "" {
		// Direct handler call outside a ServeMux pattern (tests): derive the id
		// from the URL path /api/tasks/{id}/canary/rotate.
		parts := strings.Split(strings.Trim(r.URL.EscapedPath(), "/"), "/")
		if len(parts) >= 4 && parts[0] == "api" && parts[1] == "tasks" {
			idStr = parts[2]
		}
	}
	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	if _, ok := s.m.Task(idStr); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	tok, err := pg.RotateTaskCanary(r.Context(), id)
	switch {
	case err == nil:
	case errors.Is(err, db.ErrNoTaskCanary):
		writeErr(w, http.StatusConflict, err.Error())
		return
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Load the new hook version into the running proxy now, without waiting
	// for the next periodic reload or restart.
	s.m.reloadTamperHooks()
	writeJSON(w, http.StatusOK, map[string]string{"task_id": idStr, "token": tok})
}
