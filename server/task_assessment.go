// Assessment guidance API (onda 5.3 / F9): per-task operator-provided binding
// context stored through the db layer (task_assessments, migration 0031).
// Absence is data, not an error: GET of a task without an assessment answers
// 200 {}; unknown task ids answer 404 on both verbs. PUT replaces the whole
// row (omitted lists are cleared, never merged).
package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) taskAssessmentGet(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	task, terr := s.m.PG().GetTask(id)
	if terr != nil {
		log.Printf("[assessment] task lookup failed for %d: %v", id, terr)
		writeErr(w, 500, "task lookup failed")
		return
	}
	if task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	a, found, err := s.m.PG().GetTaskAssessment(r.Context(), id)
	if err != nil {
		log.Printf("[assessment] get for task %d failed: %v", id, err)
		writeErr(w, 500, "assessment query failed")
		return
	}
	if !found {
		writeJSON(w, 200, map[string]any{})
		return
	}
	writeJSON(w, 200, a)
}

func (s *Server) taskAssessmentPut(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var a db.Assessment
	dec := json.NewDecoder(r.Body)
	if derr := dec.Decode(&a); derr != nil && !errors.Is(derr, io.EOF) {
		writeErr(w, 400, "bad assessment JSON: "+derr.Error())
		return
	}
	// An empty body means "clear everything": the zero Assessment replaces the row.
	task, terr := s.m.PG().GetTask(id)
	if terr != nil {
		log.Printf("[assessment] task lookup failed for %d: %v", id, terr)
		writeErr(w, 500, "task lookup failed")
		return
	}
	if task == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if uerr := s.m.PG().UpsertTaskAssessment(r.Context(), id, a); uerr != nil {
		if errors.Is(uerr, db.ErrBadAvoidKind) {
			writeErr(w, 400, uerr.Error())
			return
		}
		log.Printf("[assessment] upsert for task %d failed: %v", id, uerr)
		writeErr(w, 500, "assessment upsert failed")
		return
	}
	writeJSON(w, 200, a)
}
