package server

// audit_verify_test.go — HTTP contract tests for GET /api/audit/{task}/verify
// (PR5). The route is exercised through the real apiRoutes mux with the
// standard requirePerm middleware; authentication is provided by injecting a
// Principal (the same seam the middleware itself uses), so the endpoint's
// filesystem logic is tested without a session store. The ledgers are
// written by the vendored Python AuditChainWriter, so the 200 cases prove
// the full Go↔Python parity path end to end (see sandbox/pep_audit_test.go
// for the exhaustive cross-language matrix).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rhodawk-AI/platform/server/perm"
)

// newAuditVerifyTestServer builds the endpoint behind the REAL requirePerm
// middleware with the exact production route registration. The Server is
// constructed directly (&Server{...} — the auditVerify handler and the
// permission middleware touch no store), so these tests run without a
// database. The returned handler does NOT inject a principal: the
// unauthenticated case exercises authenticate()'s errNoToken path, which
// answers 401 before any session store is consulted; auditDo injects the
// principal for the authenticated cases.
func newAuditVerifyTestServer(t *testing.T, auditRoot string) http.Handler {
	t.Helper()
	s := &Server{auditRoot: auditRoot, ctx: t.Context()}
	mux := newAPIMux()
	s.handle(mux, "GET /api/audit/{task}/verify", perm.Authenticated, s.auditVerify)
	return s.requirePerm(mux)
}

// auditDo issues an authenticated GET /api/audit/{task}/verify (principal
// injected, the same seam requirePerm itself reads) and returns the recorder.
func auditDo(t *testing.T, h http.Handler, task string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/audit/"+task+"/verify", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, withPrincipal(req, Principal{UserID: 7, Username: "audit-tester"}))
	return rec
}

// writeAuditFixtures generates a valid multi-decision ledger (and returns
// its path) with the vendored Python writer.
func writeAuditFixtures(t *testing.T, task string) string {
	t.Helper()
	pepRoot := filepath.Join("..", "pep")
	if _, err := os.Stat(filepath.Join(pepRoot, "rhodawk", "proxy", "audit.py")); err != nil {
		t.Skipf("vendored pep module not found: %v", err)
	}
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not on PATH: audit fixtures need it")
	}
	dir := filepath.Join(t.TempDir(), "audit-root", "_pep", task, "audit")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := `
import sys
sys.path.insert(0, ".")
from rhodawk.proxy.audit import AuditChainWriter
w = AuditChainWriter(sys.argv[1], manifest_sha256="cd"*32, program_handle="endpoint-test", fsync=True)
w.boot(extra={"deployment": "endpoint-test"})
w.write("ALLOW", "GET allowed", client_ip="172.29.0.9", method="GET",
        scheme="http", host="example.com", port=80, path="/")
w.shutdown(extra={"reason": "endpoint-test"})
`
	ledger := filepath.Join(dir, "audit_chain.jsonl")
	cmd := exec.Command("python3", "-c", script, ledger)
	cmd.Dir = pepRoot
	var errOut strings.Builder
	cmd.Stderr = &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("python ledger writer failed: %v\nstderr: %s", err, errOut.String())
	}
	return ledger
}

// TestAuditVerifyEndpoint walks the response contract.
func TestAuditVerifyEndpoint(t *testing.T) {
	const task = "42"
	ledger := writeAuditFixtures(t, task)
	// <root>/_pep/<task>/audit/audit_chain.jsonl → four Dir levels to <root>.
	auditRoot := filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(ledger))))
	h := newAuditVerifyTestServer(t, auditRoot)

	t.Run("unauthenticated 401", func(t *testing.T) {
		h2 := newAuditVerifyTestServer(t, auditRoot)
		req := httptest.NewRequest(http.MethodGet, "/api/audit/"+task+"/verify", nil)
		rec := httptest.NewRecorder()
		// No principal injected: the middleware must authenticate and fail
		// closed with 401 before the handler (and any store) is reached.
		h2.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("status = %d, want 401 (body: %s)", rec.Code, rec.Body.String())
		}
	})

	t.Run("malformed and traversal task ids are 400", func(t *testing.T) {
		// Encoded traversal and every other malformed id arrive at the
		// handler as a single segment and must be rejected with 400. (Raw
		// ".." and "." segments are normalized by net/http's ServeMux before
		// the handler runs — asserted below — so only encoded forms and
		// format violations actually reach auditTaskIDValid.)
		for _, bad := range []string{
			"%2e%2e", "x%2Fy", "..%2F..%2Fetc", "%5C", "%00", "-x", "_x",
			strings.Repeat("a", 65), "%2e%2e%2f%2e%2e",
		} {
			rec := auditDo(t, h, bad)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("task %q: status = %d, want 400 (body: %s)", bad, rec.Code, rec.Body.String())
			}
			var body map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if msg, _ := body["error"].(string); msg != "invalid task id" {
				t.Fatalf("task %q: error body %q, want \"invalid task id\"", bad, rec.Body.String())
			}
		}
		// A raw "../" is normalized by net/http's ServeMux BEFORE the
		// handler runs (redirect to the cleaned path, two levels up from
		// /api/audit) — it can never reach the endpoint, so nothing
		// traverses.
		req := httptest.NewRequest(http.MethodGet, "/api/audit/../../verify", nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, withPrincipal(req, Principal{UserID: 7, Username: "audit-tester"}))
		if rec.Code != http.StatusTemporaryRedirect || rec.Header().Get("Location") != "/verify" {
			t.Fatalf("raw ../: status = %d location = %q, want a 307 to the cleaned /verify",
				rec.Code, rec.Header().Get("Location"))
		}
	})

	t.Run("missing ledger 404 without host path leak", func(t *testing.T) {
		rec := auditDo(t, h, "999")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404 (body: %s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), auditRoot) || strings.Contains(rec.Body.String(), "_pep") {
			t.Fatalf("404 body leaks host paths: %s", rec.Body.String())
		}
	})

	t.Run("symlink escape is refused", func(t *testing.T) {
		esc := filepath.Join(t.TempDir(), "outside", "secret.jsonl")
		if err := os.MkdirAll(filepath.Dir(esc), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(esc, []byte("{}\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		// _pep/evil/audit is a symlink pointing OUTSIDE the audit root...
		dir := filepath.Join(auditRoot, "_pep", "evil")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Dir(esc), filepath.Join(dir, "audit")); err != nil {
			t.Fatal(err)
		}
		rec := auditDo(t, h, "evil")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("symlinked audit dir: status = %d, want 404 (body: %s)", rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "outside") {
			t.Fatalf("symlink 404 leaks the target path: %s", rec.Body.String())
		}
		// ...and so is a ledger file that is itself a symlink.
		dir2 := filepath.Join(auditRoot, "_pep", "evil2", "audit")
		if err := os.MkdirAll(dir2, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(esc, filepath.Join(dir2, "audit_chain.jsonl")); err != nil {
			t.Fatal(err)
		}
		rec2 := auditDo(t, h, "evil2")
		if rec2.Code != http.StatusNotFound {
			t.Fatalf("symlinked ledger: status = %d, want 404 (body: %s)", rec2.Code, rec2.Body.String())
		}
	})

	t.Run("valid multi-plane ledger 200", func(t *testing.T) {
		rec := auditDo(t, h, task)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Rhodawk-Audit-Status"); got != "valid" {
			t.Fatalf("X-Rhodawk-Audit-Status = %q, want valid", got)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body is not JSON: %v (%s)", err, rec.Body.String())
		}
		for key, want := range map[string]any{
			"task_id": task, "valid": true, "tampered": false, "status": "valid",
			"entries": float64(3), "error": "", "verified_at": "present",
		} {
			switch want {
			case "present":
				if v, _ := body[key].(string); v == "" {
					t.Fatalf("%s missing/empty: %v", key, body[key])
				}
			default:
				if body[key] != want {
					t.Fatalf("%s = %v, want %v", key, body[key], want)
				}
			}
		}
		counts := body["counts"].(map[string]any)
		for k, want := range map[string]float64{"BOOT": 1, "ALLOW": 1, "SHUTDOWN": 1} {
			if counts[k] != want {
				t.Fatalf("counts[%s] = %v, want %v", k, counts[k], want)
			}
		}
		if body["failed_line"] != nil {
			t.Fatalf("failed_line = %v, want null", body["failed_line"])
		}
		if tip, _ := body["tip_hash"].(string); len(tip) != 64 {
			t.Fatalf("tip_hash = %q, want a 64-char digest", tip)
		}
		manifests, ok := body["manifest_sha256s"].([]any)
		if !ok || len(manifests) != 1 {
			t.Fatalf("manifest_sha256s = %v, want one entry", body["manifest_sha256s"])
		}
	})

	t.Run("1-byte tampered ledger 200 tampered", func(t *testing.T) {
		raw, err := os.ReadFile(ledger)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(raw), "\n")
		lines[0] = strings.Replace(lines[0], `"BOOT"`, `"B00T"`, 1)
		if err := os.WriteFile(ledger, []byte(strings.Join(lines, "\n")), 0o644); err != nil {
			t.Fatal(err)
		}
		rec := auditDo(t, h, task)
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Rhodawk-Audit-Status"); got != "tampered" {
			t.Fatalf("X-Rhodawk-Audit-Status = %q, want tampered", got)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body is not JSON: %v", err)
		}
		if body["valid"] != false || body["tampered"] != true || body["status"] != "tampered" {
			t.Fatalf("validity flags wrong: %v", body)
		}
		if line, _ := body["failed_line"].(float64); line != 1 {
			t.Fatalf("failed_line = %v, want 1", body["failed_line"])
		}
		if msg, _ := body["error"].(string); !strings.Contains(msg, "curr_hash mismatch") {
			t.Fatalf("error = %q, want the curr_hash mismatch text", msg)
		}
	})

	t.Run("unset audit root answers 404", func(t *testing.T) {
		h2 := newAuditVerifyTestServer(t, "")
		rec := auditDo(t, h2, task)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404 (body: %s)", rec.Code, rec.Body.String())
		}
	})
}
