package sandbox

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
)

// AuditClient is an additive runner capability; older runners fail explicitly
// instead of silently presenting their Docker tasks as fully observed.
type AuditClient interface {
	AuditTasks(context.Context, string) (AuditTasksPage, error)
	ReadTaskAudit(context.Context, string, string) (AuditPage, error)
}

func (c *Client) AuditTasks(ctx context.Context, after string) (AuditTasksPage, error) {
	var page AuditTasksPage
	err := c.doJSON(ctx, http.MethodGet, "/v1/access-audit/tasks?after="+url.QueryEscape(after), nil, &page)
	return page, err
}

func (c *Client) ReadTaskAudit(ctx context.Context, taskID, cursor string) (AuditPage, error) {
	var page AuditPage
	if err := ValidateTaskID(taskID); err != nil {
		return page, err
	}
	err := c.doJSON(ctx, http.MethodGet, "/v1/tasks/"+url.PathEscape(taskID)+"/access-audit?cursor="+url.QueryEscape(cursor), nil, &page)
	return page, err
}

func (rs *RunnerServer) handleAuditTasks(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	backend, ok := rs.backend.(AuditClient)
	if !ok {
		writeRunnerErr(w, http.StatusNotImplemented, "access audit unavailable")
		return
	}
	page, err := backend.AuditTasks(r.Context(), r.URL.Query().Get("after"))
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, page)
}

func (rs *RunnerServer) handleTaskAudit(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	backend, ok := rs.backend.(AuditClient)
	if !ok {
		writeRunnerErr(w, http.StatusNotImplemented, "access audit unavailable")
		return
	}
	page, err := backend.ReadTaskAudit(r.Context(), r.PathValue("id"), r.URL.Query().Get("cursor"))
	if errors.Is(err, os.ErrNotExist) {
		writeRunnerErr(w, http.StatusNotFound, "task audit unavailable")
		return
	}
	if err != nil {
		rs.writeBackendErr(w, err)
		return
	}
	writeRunnerJSON(w, http.StatusOK, page)
}
