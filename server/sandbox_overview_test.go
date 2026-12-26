package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/server/perm"
)

// overviewServer is a panel whose runner is the given handler, reached through
// the real client.
func overviewServer(t *testing.T, runner http.HandlerFunc) (*Server, string) {
	t.Helper()
	srv := httptest.NewServer(runner)
	t.Cleanup(srv.Close)
	s := newEgressTestServer(t.TempDir())
	s.m.tasks["7"].Name = "Acme external"
	s.sandboxClient = sandbox.NewClient(srv.URL, "runner-token-value")
	return s, srv.URL
}

// runnerWith answers health and, when tasks is not nil, GET /v1/tasks.
func runnerWith(tasks *sandbox.TasksResponse) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/health":
			writeJSON(w, 200, sandbox.HealthResponse{OK: true, Docker: true, Version: "1.2.3"})
		case r.URL.Path == "/v1/tasks" && tasks != nil:
			writeJSON(w, 200, tasks)
		default:
			http.NotFound(w, r)
		}
	}
}

func getOverview(t *testing.T, s *Server) (sandboxOverviewResponse, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.sandboxOverview(rec, httptest.NewRequest(http.MethodGet, "/api/sandbox/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
	}
	var resp sandboxOverviewResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Tasks == nil {
		t.Errorf("tasks is null: %s", rec.Body)
	}
	return resp, rec.Body.String()
}

func TestSandboxOverviewListsTasks(t *testing.T) {
	running := sandbox.ComponentStatus{Name: "artex-worker-7", State: sandbox.StateRunning, Ready: true, CreatedAt: "2026-12-25T10:00:00Z"}
	s, _ := overviewServer(t, runnerWith(&sandbox.TasksResponse{Backend: sandbox.BackendDocker, Total: 4, Tasks: []sandbox.TaskStatus{
		{TaskID: "7", Health: sandbox.HealthHealthy, Tracked: true, Worker: running, Proxy: running,
			Scope: sandbox.ScopeStatus{Known: true, Domains: []string{"example.com"}, CIDRs: []string{}}},
		{TaskID: "retest-9", Health: sandbox.HealthStopped},
		{TaskID: "../../etc"},
	}}))
	long := strings.Repeat("é", 400)
	lines := []string{`not json`}
	for i := range 30 {
		lines = append(lines, egressLine(i))
	}
	writeEgressLog(t, s.m.dir, "7", append(lines, `{"ts":"2026-12-25T10:00:01Z","host":"`+long+`","port":80,"decision":"deny","secret":"x"}`))

	resp, body := getOverview(t, s)
	if resp.SandboxMode != "required" || resp.Backend != "docker" || resp.TasksError != "" || resp.TasksTotal != 4 ||
		resp.Runner != (overviewRunner{Reachable: true, BackendOK: true, Version: "1.2.3"}) {
		t.Fatalf("overview = %+v", resp)
	}
	if _, err := time.Parse(time.RFC3339, resp.GeneratedAt); err != nil {
		t.Error(err)
	}
	if len(resp.Tasks) != 2 {
		t.Fatalf("%d tasks, want 2: the invalid ID is dropped", len(resp.Tasks))
	}
	task := resp.Tasks[0]
	if task.Name != "Acme external" || task.Worker != running || task.Scope.Domains[0] != "example.com" {
		t.Errorf("task 7 = %+v", task)
	}
	if e := task.Egress; !e.AuditWritten || !e.EntriesTruncated || len(e.Entries) != overviewMaxEntries {
		t.Fatalf("egress: written=%t truncated=%t, %d entries", e.AuditWritten, e.EntriesTruncated, len(e.Entries))
	}
	last := task.Egress.Entries[overviewMaxEntries-1]
	if last.Decision != "deny" || len(last.Host) > overviewMaxFieldLen || !strings.HasPrefix(long, last.Host) || last.Host == "" {
		t.Errorf("last entry = %+v, want the newest one with a clipped host", last)
	}
	if e := resp.Tasks[1].Egress; e.AuditWritten || e.Entries == nil {
		t.Errorf("task without a log: %+v", e)
	}
	if strings.Contains(body, "runner-token-value") || strings.Contains(body, s.m.dir) {
		t.Errorf("the response holds the runner token or a path: %s", body)
	}
}

// Links in the audit tree do not lead the panel to another file, and only the
// end of a large log is read.
func TestSandboxOverviewAuditReads(t *testing.T) {
	s, _ := overviewServer(t, runnerWith(&sandbox.TasksResponse{Tasks: []sandbox.TaskStatus{{TaskID: "7"}, {TaskID: "8"}, {TaskID: "9"}}}))
	outside := t.TempDir()
	writeEgressLog(t, outside, "8", []string{egressLine(1)})
	writeEgressLog(t, s.m.dir, "7", []string{egressLine(1), strings.Repeat("x", overviewTailBytes), egressLine(2)})
	// Task 8: the directory leads out of the data root. Task 9: the file leads to another log.
	if err := os.Symlink(filepath.Join(outside, "egress-audit", "8"), filepath.Join(s.m.dir, "egress-audit", "8")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if err := os.Mkdir(filepath.Join(s.m.dir, "egress-audit", "9"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../7/egress.jsonl", filepath.Join(s.m.dir, "egress-audit", "9", "egress.jsonl")); err != nil {
		t.Fatal(err)
	}
	resp, _ := getOverview(t, s)
	if e := resp.Tasks[0].Egress; len(e.Entries) != 1 || e.Entries[0].Host != "h2.example" || !e.EntriesTruncated {
		t.Errorf("large log: %+v, want only the line after the window's start", e)
	}
	for _, task := range resp.Tasks[1:] {
		if task.Egress.AuditWritten || len(task.Egress.Entries) != 0 {
			t.Errorf("task %s: a link was followed: %+v", task.TaskID, task.Egress)
		}
	}
}

func TestSandboxOverviewDegraded(t *testing.T) {
	answer := func(code int, v any) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, code, v) }
	}
	secret := map[string]string{"error": "secret detail"}
	for name, tc := range map[string]struct {
		runner        http.HandlerFunc
		reachable, ok bool
		runnerErr     string
		tasksErr      string
	}{
		"older runner":   {runnerWith(nil), true, true, "", runnerErrUnsupported},
		"backend down":   {answer(409, sandbox.HealthResponse{Version: "1.2.3"}), true, false, runnerErrBackend, runnerErrBackend},
		"wrong token":    {answer(401, secret), true, false, runnerErrUnauthorized, runnerErrUnauthorized},
		"runner failing": {answer(500, secret), false, false, runnerErrUnreachable, runnerErrUnreachable},
		"wrong URL":      {http.NotFound, false, false, runnerErrUnreachable, runnerErrUnreachable},
		"not the runner": {func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") }, false, false, runnerErrUnreachable, runnerErrUnreachable},
		"list fails": {func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/tasks" {
				writeJSON(w, 409, secret)
				return
			}
			runnerWith(nil)(w, r)
		}, true, true, "", runnerErrBackend},
	} {
		t.Run(name, func(t *testing.T) {
			s, base := overviewServer(t, tc.runner)
			resp, body := getOverview(t, s)
			if resp.Runner.Reachable != tc.reachable || resp.Runner.BackendOK != tc.ok || resp.Runner.Error != tc.runnerErr || resp.TasksError != tc.tasksErr || len(resp.Tasks) != 0 {
				t.Errorf("overview = %+v", resp)
			}
			if strings.Contains(body, "secret detail") || strings.Contains(body, base) {
				t.Errorf("the response holds the runner's error: %s", body)
			}
		})
	}

	t.Run("runner down", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close()
		s := newEgressTestServer(t.TempDir())
		s.sandboxClient = sandbox.NewClient(srv.URL, "")
		if resp, _ := getOverview(t, s); resp.Runner.Reachable || resp.Runner.Error != runnerErrUnreachable || resp.TasksError != runnerErrUnreachable {
			t.Errorf("overview = %+v", resp)
		}
	})
	t.Run("slow runner", func(t *testing.T) {
		s, _ := overviewServer(t, func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		if resp := s.readSandboxOverview(ctx); resp.Runner.Error != runnerErrTimeout || resp.TasksError != runnerErrTimeout {
			t.Errorf("overview = %+v", resp)
		}
	})
	t.Run("no client", func(t *testing.T) {
		if resp, _ := getOverview(t, newEgressTestServer(t.TempDir())); resp.TasksError != runnerErrNotConfigured {
			t.Errorf("overview = %+v", resp)
		}
	})
	t.Run("sandbox off", func(t *testing.T) {
		s, _ := overviewServer(t, func(http.ResponseWriter, *http.Request) { t.Error("the runner was called") })
		s.sandboxMode = sandbox.ModeOff
		if resp, _ := getOverview(t, s); resp.SandboxMode != "off" || resp.Runner != (overviewRunner{}) || resp.TasksError != "" {
			t.Errorf("overview = %+v", resp)
		}
	})
}

func TestSandboxOverviewNeedsLogin(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef")}
	mux := s.apiRoutes()
	if p := mux.perms["GET /api/sandbox/overview"]; p != perm.Authenticated {
		t.Errorf("permission = %v, want Authenticated", p)
	}
	rec := httptest.NewRecorder()
	s.requireAuth(s.requirePerm(mux)).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sandbox/overview", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("without a session: HTTP %d, want 401", rec.Code)
	}
}
