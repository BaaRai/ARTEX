package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// taskAuthorization serves GET and PUT for a task's assessment-authorization
// record (spec P0.1): the operator-declared testing window, permitted/prohibited
// activity classes, and traffic envelope. GET returns the record or
// {authorized:false} when none exists; PUT upserts it (or clears it with
// {"clear":true}). Enforcement is in the intercept gate (AuthorizationGate).
func (s *Server) taskAuthorization(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(i64s(id)); !ok {
		writeErr(w, 404, "task not found")
		return
	}

	if r.Method == http.MethodPut {
		var in struct {
			WindowStart          *time.Time `json:"window_start"`
			WindowEnd            *time.Time `json:"window_end"`
			PermittedActivities  []string   `json:"permitted_activities"`
			ProhibitedActivities []string   `json:"prohibited_activities"`
			MaxRequestsPerMinute int        `json:"max_requests_per_minute"`
			MaxConcurrency       int        `json:"max_concurrency"`
			AuthorizedBy         string     `json:"authorized_by"`
			Note                 string     `json:"note"`
			Clear                bool       `json:"clear"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF {
			writeErr(w, 400, "invalid authorization payload")
			return
		}
		if in.Clear {
			if err := s.m.pg.DeleteAssessmentAuthorization(id); err != nil {
				writeErr(w, 500, "could not clear authorization")
				return
			}
			writeJSON(w, 200, map[string]any{"task_id": id, "authorized": false})
			return
		}
		a := &db.AssessmentAuthorization{
			TaskID:               id,
			WindowStart:          in.WindowStart,
			WindowEnd:            in.WindowEnd,
			PermittedActivities:  in.PermittedActivities,
			ProhibitedActivities: in.ProhibitedActivities,
			MaxRequestsPerMinute: in.MaxRequestsPerMinute,
			MaxConcurrency:       in.MaxConcurrency,
			AuthorizedBy:         in.AuthorizedBy,
			Note:                 in.Note,
		}
		if err := s.m.pg.SetAssessmentAuthorization(a); err != nil {
			writeErr(w, 400, "invalid authorization: "+err.Error())
			return
		}
		got, err := s.m.pg.GetAssessmentAuthorization(id)
		if err != nil {
			writeErr(w, 500, "saved but could not reload authorization")
			return
		}
		writeJSON(w, 200, got)
		return
	}

	a, err := s.m.pg.GetAssessmentAuthorization(id)
	if errors.Is(err, db.ErrAuthorizationNotFound) {
		writeJSON(w, 200, map[string]any{"task_id": id, "authorized": false})
		return
	}
	if err != nil {
		writeErr(w, 500, "could not load authorization")
		return
	}
	writeJSON(w, 200, a)
}
