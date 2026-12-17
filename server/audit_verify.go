package server

// audit_verify.go — GET /api/audit/{task}/verify (PR5).
//
// The artex API server verifies a task's PEP hash-chained audit ledger
// (audit_chain.jsonl) with the Go verifier in sandbox/pep_audit.go, which is
// byte-for-byte parity with pep/rhodawk/proxy/audit.py. The ledger lives
// under ARTEX_AUDIT_ROOT at _pep/<task>/audit/audit_chain.jsonl — the same
// runner-local tree artex-runner's ensureTaskPEP creates (audit dir 0755
// owned by 10003:10003, ledger 0644), so the API server only ever needs the
// READ side: writes stay exclusive to the PEP user, and ca-priv (0700,
// private CA key) is never reachable through this endpoint.
//
// Response contract:
//   - 401/403 by the standard auth middleware (perm.Authenticated route);
//   - 400 on a malformed task id (empty, path separators, "..", NUL, or
//     anything outside the runner's task-id format — mirrored from
//     sandbox/validate.go);
//   - 404 when no ledger exists for the task, when no audit root is
//     configured, or when path resolution fails (symlink/traversal escape)
//     — error bodies never echo host filesystem paths;
//   - 403 when the ledger exists but is not readable by the server's UID;
//   - 200 with the verification payload and the X-Rhodawk-Audit-Status
//     header ("valid" or "tampered"; tampered is true whenever valid is
//     false — a zero-entry ledger fails closed).

import (
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Rhodawk-AI/platform/sandbox"
)

// WithAuditRoot points the audit-verify endpoint at the audit root to read
// ledgers under (ARTEX_AUDIT_ROOT). Empty (the zero value) means no ledger
// is discoverable: every task then answers 404.
func WithAuditRoot(root string) Option {
	return func(s *Server) { s.auditRoot = root }
}

// auditTaskIDValid mirrors sandbox.isValidTaskID (sandbox/validate.go) — the
// exact rule the runner enforces for the artex-pep-<task> and directory
// naming. Anything with path separators, null bytes, leading dots, ".." or
// non-ASCII is rejected here so the os.Root lookup below only ever sees a
// single safe path element.
func auditTaskIDValid(id string) bool {
	if len(id) == 0 || len(id) > 64 {
		return false
	}
	c0 := id[0]
	if !(c0 >= 'a' && c0 <= 'z' || c0 >= 'A' && c0 <= 'Z' || c0 >= '0' && c0 <= '9') {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-') {
			return false
		}
		if c == '.' && id[i-1] == '.' {
			return false
		}
	}
	return true
}

// auditVerify handles GET /api/audit/{task}/verify.
func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request) {
	task := r.PathValue("task")
	if !auditTaskIDValid(task) {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	root := s.auditRoot
	if root == "" {
		// ARTEX_AUDIT_ROOT unset: verification is not wired up in this
		// deployment. Same answer as a missing ledger, no path leakage.
		writeErr(w, http.StatusNotFound, "no audit ledger for task")
		return
	}
	rootHandle, err := os.OpenRoot(root)
	if err != nil {
		// The root itself is unusable (missing volume, bad mount): from the
		// caller's perspective no ledger exists for the task.
		writeErr(w, http.StatusNotFound, "no audit ledger for task")
		return
	}
	defer rootHandle.Close()
	// os.Root anchors resolution at the audit root: a symlink or ".."
	// component cannot resolve outside it, so the validated task id is the
	// only variable part of the path.
	ledgerPath := filepath.Join("_pep", task, "audit", "audit_chain.jsonl")
	ledger, err := rootHandle.Open(ledgerPath)
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			writeErr(w, http.StatusForbidden, "audit ledger not readable")
			return
		}
		writeErr(w, http.StatusNotFound, "no audit ledger for task")
		return
	}
	defer ledger.Close()

	res := sandbox.VerifyAuditChainReader(ledger)
	w.Header().Set("X-Rhodawk-Audit-Status", res.Status)
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":          task,
		"valid":            res.Valid,
		"tampered":         res.Tampered,
		"status":           res.Status,
		"entries":          res.Entries,
		"counts":           res.Counts,
		"manifest_sha256s": res.ManifestSHA256s,
		"tip_hash":         res.TipHash,
		"failed_line":      res.FailedLine,
		"error":            res.Error,
		"verified_at":      time.Now().UTC().Format(time.RFC3339),
	})
}
