package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

var testDiagKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

// diagServer builds a server whose only wired dependency is the database ping.
func diagServer(t *testing.T, ping func(context.Context) error) *Server {
	t.Helper()
	s, _ := newReadyServer(t, ping)
	s.m.dir = t.TempDir()
	return s
}

func diagRequest(t *testing.T, s *Server) (int, diagnosticsResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.diagnostics(rec, httptest.NewRequest(http.MethodGet, "/api/diagnostics", nil))
	var out diagnosticsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode body %q: %v", rec.Body.String(), err)
	}
	return rec.Code, out
}

func diagFind(t *testing.T, out diagnosticsResponse, id string) diagnosticCheck {
	t.Helper()
	for _, c := range out.Checks {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("check %q missing from %+v", id, out.Checks)
	return diagnosticCheck{}
}

func TestDiagnosticsAllChecks(t *testing.T) {
	s := diagServer(t, func(context.Context) error { return nil })
	s.sandboxClient = &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Workers: 3, Version: "1.2.3"}}
	s.sandboxMode = sandbox.ModeRequired
	s.engine = &Engine{readiness: func() bool { return true }}
	s.llmProf = "deepseek"
	if err := os.Mkdir(filepath.Join(s.m.dir, "egress-audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_SECRET_KEY", testDiagKey)

	code, out := diagRequest(t, s)
	if code != http.StatusOK || !out.OK {
		t.Fatalf("status = %d ok = %t, want 200 true", code, out.OK)
	}
	wantIDs := []string{"database", "sandbox_mode", "sandbox_runner", "llm", "secret_key", "data_dir", "egress_audit", "build"}
	if len(out.Checks) != len(wantIDs) {
		t.Fatalf("checks = %d, want %d: %+v", len(out.Checks), len(wantIDs), out.Checks)
	}
	for i, id := range wantIDs {
		c := out.Checks[i]
		if c.ID != id {
			t.Fatalf("check %d = %q, want %q", i, c.ID, id)
		}
		if c.Status != diagOK || c.Hint != "" {
			t.Fatalf("check %s = %+v, want ok with no hint", id, c)
		}
	}
	if got := diagFind(t, out, "sandbox_runner").Detail; got != "runner 1.2.3, 3 workers, docker ok" {
		t.Fatalf("runner detail = %q", got)
	}
	if got := diagFind(t, out, "llm").Detail; got != "configured (deepseek)" {
		t.Fatalf("llm detail = %q", got)
	}
	if got := diagFind(t, out, "secret_key").Detail; got != "ARTEX_SECRET_KEY (environment)" {
		t.Fatalf("secret_key detail = %q", got)
	}
	if got := diagFind(t, out, "build").Detail; !strings.HasPrefix(got, BuildVersion+" (") {
		t.Fatalf("build detail = %q", got)
	}
	if out.Build.Version != BuildVersion {
		t.Fatalf("build version = %q", out.Build.Version)
	}
}

func TestDiagnosticsSandboxOff(t *testing.T) {
	s := diagServer(t, func(context.Context) error { return nil })
	s.sandboxMode = sandbox.ModeOff
	t.Setenv("ARTEX_SECRET_KEY", testDiagKey)

	code, out := diagRequest(t, s)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if out.OK {
		t.Fatalf("ok = true, want false with no LLM provider")
	}
	if c := diagFind(t, out, "sandbox_mode"); c.Status != diagWarn || c.Hint != "enable_sandbox" || !strings.Contains(c.Detail, "off") {
		t.Fatalf("sandbox_mode = %+v", c)
	}
	if c := diagFind(t, out, "sandbox_runner"); c.Status != diagSkip || c.Detail != "sandbox is off" {
		t.Fatalf("sandbox_runner = %+v", c)
	}
	if c := diagFind(t, out, "egress_audit"); c.Status != diagSkip || c.Detail != "sandbox is off" {
		t.Fatalf("egress_audit = %+v", c)
	}
	if c := diagFind(t, out, "llm"); c.Status != diagError || c.Hint != "configure_llm" {
		t.Fatalf("llm = %+v", c)
	}
}

func TestDiagnosticsRunnerFailures(t *testing.T) {
	cases := []struct {
		name   string
		stub   *stubSandboxClient
		detail string
		hint   string
	}{
		{"unauthorized", &stubSandboxClient{healthEr: sandbox.ErrUnauthorized}, "runner rejected the token", "check_runner_token"},
		{"no docker", &stubSandboxClient{healthEr: sandbox.ErrDockerUnavailable}, "runner cannot reach the Docker socket", "fix_docker_socket"},
		{"unreachable", &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}, "runner unreachable", "start_runner"},
		{"health says no docker", &stubSandboxClient{health: sandbox.HealthResponse{OK: true}}, "runner cannot reach the Docker socket", "fix_docker_socket"},
		{"health says not ok", &stubSandboxClient{health: sandbox.HealthResponse{Docker: true}}, "runner unreachable", "start_runner"},
		{"no client", nil, "runner client is not configured", "configure_runner"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := diagServer(t, func(context.Context) error { return nil })
			s.sandboxMode = sandbox.ModeRequired
			if tc.stub != nil {
				s.sandboxClient = tc.stub
			}
			_, out := diagRequest(t, s)
			c := diagFind(t, out, "sandbox_runner")
			if c.Status != diagError || c.Detail != tc.detail || c.Hint != tc.hint {
				t.Fatalf("sandbox_runner = %+v, want %q / %q", c, tc.detail, tc.hint)
			}
		})
	}
}

func TestDiagnosticsDatabaseDown(t *testing.T) {
	s := diagServer(t, func(context.Context) error { return errors.New("connection refused") })

	_, out := diagRequest(t, s)
	c := diagFind(t, out, "database")
	if c.Status != diagError || c.Detail != "PostgreSQL is not reachable" || c.Hint != "configure_postgres" {
		t.Fatalf("database = %+v", c)
	}
	if out.OK {
		t.Fatal("ok = true, want false")
	}
}

func TestDiagnosticsMissingDataDir(t *testing.T) {
	s := diagServer(t, func(context.Context) error { return nil })
	s.m.dir = ""
	s.sandboxMode = sandbox.ModeRequired

	_, out := diagRequest(t, s)
	if c := diagFind(t, out, "data_dir"); c.Status != diagSkip || c.Detail != "no data directory configured" {
		t.Fatalf("data_dir = %+v", c)
	}
	if c := diagFind(t, out, "egress_audit"); c.Status != diagWarn || c.Hint != "check_audit_mount" {
		t.Fatalf("egress_audit = %+v", c)
	}
}

func TestDiagnosticsEgressAuditConflict(t *testing.T) {
	s := diagServer(t, func(context.Context) error { return nil })
	s.sandboxMode = sandbox.ModeRequired
	if err := os.WriteFile(filepath.Join(s.m.dir, "egress-audit"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, out := diagRequest(t, s)
	c := diagFind(t, out, "egress_audit")
	if c.Status != diagError || c.Detail != "exists but is not a directory" || c.Hint != "remove_audit_conflict" {
		t.Fatalf("egress_audit = %+v", c)
	}
}

// A fresh install with nothing wired still answers 200 with every check present.
func TestDiagnosticsAlwaysAnswers(t *testing.T) {
	s := diagServer(t, func(context.Context) error { return errors.New("down") })
	s.sandboxMode = sandbox.ModeRequired
	s.m.dir = ""
	t.Setenv("ARTEX_SECRET_KEY", "")
	t.Setenv("ARTEX_JWT_KEY_DIR", t.TempDir())

	code, out := diagRequest(t, s)
	if code != http.StatusOK {
		t.Fatalf("status = %d, want 200", code)
	}
	if out.OK || len(out.Checks) != 8 {
		t.Fatalf("ok = %t checks = %d, want false 8", out.OK, len(out.Checks))
	}
	if c := diagFind(t, out, "secret_key"); c.Status != diagError || c.Hint != "restore_secret_key" {
		t.Fatalf("secret_key = %+v", c)
	}
}
