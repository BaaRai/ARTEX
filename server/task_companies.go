package server

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Company links on an existing task (issue #1679). The task list filters on the
// approved company links, and asset attribution reads them, but there was no
// operator path to create or approve one: the only ways were company_ids at
// creation or a hand-written row that a restart then dropped from the filter.
// These three routes are that path, and each one refreshes the live task so the
// filter sees the change without a restart.

// taskCompanyLinks is GET /api/tasks/{id}/companies.
func (s *Server) taskCompanyLinks(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	links, err := s.m.PG().ListTaskCompanyLinks(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"companies": links})
}

// linkTaskCompany is POST /api/tasks/{id}/companies. It adds the company, or
// approves the link that is already there, which is what an operator means by
// "attach this company to the task".
func (s *Server) linkTaskCompany(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	task, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if isTerminalStatus(task.lifecycleSnapshot().Status) {
		writeErr(w, http.StatusConflict, "a finished task cannot change its company scope")
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	var request struct {
		CompanyID int64 `json:"company_id"`
		// ApprovedByOperator defaults to true: the operator is the one asking.
		// Passing false records a link without authorizing it, which is what an
		// agent-created suggestion looks like.
		ApprovedByOperator *bool `json:"approved_by_operator"`
	}
	if err := decode(w, r, &request); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.CompanyID <= 0 {
		writeErr(w, http.StatusBadRequest, "company_id is required")
		return
	}
	approved := request.ApprovedByOperator == nil || *request.ApprovedByOperator
	created, err := s.m.PG().LinkTaskCompany(id, request.CompanyID, approved)
	if errors.Is(err, db.ErrCompanyNotFound) {
		writeErr(w, http.StatusNotFound, "company not found")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !created {
		// The link already existed: apply the approval the caller asked for.
		if _, err := s.m.PG().SetTaskCompanyApproval(id, request.CompanyID, approved); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if err := s.m.refreshTaskCompanies(task); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	links, err := s.m.PG().ListTaskCompanyLinks(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"companies": links, "created": created})
}

// unlinkTaskCompany is DELETE /api/tasks/{id}/companies/{cid}.
func (s *Server) unlinkTaskCompany(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	task, ok := s.m.Task(taskID)
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	companyID, err := strconv.ParseInt(r.PathValue("cid"), 10, 64)
	if err != nil || companyID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid company id")
		return
	}
	deleted, err := s.m.PG().UnlinkTaskCompany(id, companyID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "company link not found")
		return
	}
	if err := s.m.refreshTaskCompanies(task); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}
