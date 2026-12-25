package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// Bounds of GET /api/sandbox/overview. It reads the audit log of every listed
// task (at most sandbox.MaxStatusTasks), so each tail is smaller than the one
// of GET /api/tasks/{id}/egress.
const (
	overviewTimeout     = 8 * time.Second
	overviewTailBytes   = 32 << 10
	overviewMaxEntries  = 20
	overviewMaxFieldLen = 255
)

// taskStatusClient is the part of *sandbox.Client the overview needs beyond
// SandboxClient.
type taskStatusClient interface {
	Tasks(ctx context.Context) (sandbox.TasksResponse, error)
}

var _ taskStatusClient = (*sandbox.Client)(nil)

// Codes for a runner that did not answer as asked. The raw error stays in the
// server log: it can hold the runner's address and its response body.
const (
	runnerErrNotConfigured = "not_configured"
	runnerErrUnreachable   = "unreachable"
	runnerErrTimeout       = "timeout"
	runnerErrUnauthorized  = "unauthorized"
	runnerErrBackend       = "backend_unavailable" // the runner cannot reach Docker or Kubernetes
	runnerErrUnsupported   = "unsupported"         // a runner older than GET /v1/tasks
)

type overviewRunner struct {
	Reachable bool   `json:"reachable"`
	BackendOK bool   `json:"backend_ok"`
	Version   string `json:"version"`
	Error     string `json:"error"`
}

// overviewEntry is sandbox.EgressLogEntry without the task ID, clipped.
type overviewEntry struct {
	TS         string `json:"ts"`
	Host       string `json:"host"`
	Port       int    `json:"port"`
	ResolvedIP string `json:"resolved_ip"`
	Protocol   string `json:"protocol"`
	Decision   string `json:"decision"`
	Bytes      int64  `json:"bytes"`
}

type overviewEgress struct {
	AuditWritten     bool            `json:"audit_written"`
	Entries          []overviewEntry `json:"entries"`
	EntriesTruncated bool            `json:"entries_truncated"`
}

type overviewTask struct {
	sandbox.TaskStatus
	Name   string         `json:"name"` // empty for an unnamed task and for one the panel does not know
	Egress overviewEgress `json:"egress"`
}

// sandboxOverviewResponse is the answer. TasksError is empty only when Tasks
// comes from the runner; with a code in it, the empty list means "not known".
type sandboxOverviewResponse struct {
	SandboxMode    string         `json:"sandbox_mode"`
	Runner         overviewRunner `json:"runner"`
	Backend        string         `json:"backend"`
	Tasks          []overviewTask `json:"tasks"`
	TasksError     string         `json:"tasks_error"`
	TasksTotal     int            `json:"tasks_total"`
	TasksTruncated bool           `json:"tasks_truncated"`
	GeneratedAt    string         `json:"generated_at"`
}

// GET /api/sandbox/overview shows what the sandbox runner runs: its health, each
// task's worker and egress proxy, the allowlist the proxy was created with and
// the proxy's latest decisions. It only reads. A runner that is down, or older
// than GET /v1/tasks, is reported in the fields of a 200 answer.
func (s *Server) sandboxOverview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), overviewTimeout)
	defer cancel()
	writeJSON(w, http.StatusOK, s.readSandboxOverview(ctx))
}

func (s *Server) readSandboxOverview(ctx context.Context) sandboxOverviewResponse {
	resp := sandboxOverviewResponse{
		SandboxMode: s.sandboxMode,
		Tasks:       []overviewTask{},
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if s.sandboxMode != sandbox.ModeRequired {
		return resp // no runner: commands run in the panel's container
	}
	if s.sandboxClient == nil {
		resp.Runner.Error, resp.TasksError = runnerErrNotConfigured, runnerErrNotConfigured
		return resp
	}
	health, err := s.sandboxClient.Health(ctx)
	resp.Runner = overviewRunner{
		Reachable: err == nil || errors.Is(err, sandbox.ErrDockerUnavailable) || errors.Is(err, sandbox.ErrUnauthorized),
		BackendOK: err == nil && health.OK,
		Version:   health.Version,
	}
	if err != nil {
		resp.Runner.Error = overviewErrorCode("health", err) // a 404 here is a wrong runner URL
		resp.TasksError = resp.Runner.Error
		return resp
	}
	client, ok := s.sandboxClient.(taskStatusClient)
	if !ok {
		resp.TasksError = runnerErrUnsupported
		return resp
	}
	list, err := client.Tasks(ctx)
	if errors.Is(err, sandbox.ErrNotFound) {
		resp.TasksError = runnerErrUnsupported // not logged: an older runner answers this every time
		return resp
	}
	if err != nil {
		resp.TasksError = overviewErrorCode("task list", err)
		return resp
	}
	resp.Backend, resp.TasksTotal, resp.TasksTruncated = list.Backend, list.Total, list.Truncated
	if len(list.Tasks) > sandbox.MaxStatusTasks {
		list.Tasks, resp.TasksTruncated = list.Tasks[:sandbox.MaxStatusTasks], true
	}
	for _, ts := range list.Tasks {
		// The ID names the audit directory below.
		if sandbox.ValidateTaskID(ts.TaskID) != nil {
			continue
		}
		task := overviewTask{TaskStatus: ts, Egress: s.overviewEgress(ts.TaskID)}
		if t, ok := s.m.Task(ts.TaskID); ok {
			task.Name = t.lifecycleSnapshot().Name
		}
		resp.Tasks = append(resp.Tasks, task)
	}
	return resp
}

// overviewErrorCode logs a runner error and names it for the response.
func overviewErrorCode(what string, err error) string {
	log.Printf("[sandbox] overview: runner %s: %v", what, err)
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return runnerErrTimeout
	case errors.Is(err, sandbox.ErrUnauthorized):
		return runnerErrUnauthorized
	case errors.Is(err, sandbox.ErrDockerUnavailable):
		return runnerErrBackend
	}
	return runnerErrUnreachable
}

// overviewEgress reads the end of a task's audit log with the reader of
// GET /api/tasks/{id}/egress, which refuses links. The worker chooses the host
// it asks for, so every text field is clipped.
func (s *Server) overviewEgress(taskID string) overviewEgress {
	written, _, _, entries, truncated := tailEgressLogBytes(s.m.dir, taskID, overviewTailBytes, overviewMaxEntries)
	out := overviewEgress{AuditWritten: written, Entries: make([]overviewEntry, 0, len(entries)), EntriesTruncated: truncated}
	clip := func(v string) string { return truncateDNSLogUTF8(v, overviewMaxFieldLen) }
	for _, e := range entries {
		out.Entries = append(out.Entries, overviewEntry{
			TS: clip(e.TS), Host: clip(e.Host), Port: e.Port, ResolvedIP: clip(e.ResolvedIP),
			Protocol: clip(e.Protocol), Decision: clip(e.Decision), Bytes: e.Bytes,
		})
	}
	return out
}
