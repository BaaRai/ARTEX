package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Bounds on the audit tail this endpoint reads. The file grows for the whole
// task lifetime, so the reader must not load it whole.
const (
	egressTailBytes  = 256 << 10
	egressMaxEntries = 100
)

// taskEgressScopeErrorLabel is what the card shows when the task scope cannot
// be read (#1066): the raw error text (Postgres messages, table names) goes to
// the server log instead of the response, which the operator's browser reads.
const taskEgressScopeErrorLabel = "The task scope could not be read; see the server log."

type taskEgressResponse struct {
	SandboxMode      string                   `json:"sandbox_mode"`
	Domains          []string                 `json:"domains"`
	CIDRs            []string                 `json:"cidrs"`
	AllowRuleCount   int                      `json:"allow_rule_count"`
	ScopeError       string                   `json:"scope_error"`
	ApprovedScopeFP  string                   `json:"approved_scope_fingerprint"`
	AppliedScopeFP   string                   `json:"applied_scope_fingerprint"`
	AppliedScopeAt   string                   `json:"applied_scope_at"`
	ScopeInSync      *bool                    `json:"scope_in_sync"`
	AppliedScopeErr  string                   `json:"applied_scope_error"`
	AuditWritten     bool                     `json:"audit_written"`
	AuditSize        int64                    `json:"audit_size"`
	AuditMTime       string                   `json:"audit_mtime"`
	Entries          []sandbox.EgressLogEntry `json:"entries"`
	EntriesTruncated bool                     `json:"entries_truncated"`
}

// GET /api/tasks/{id}/egress exposes why a task's sandbox traffic was blocked:
// the allowlist the egress proxy was started with, the proxy's recent decisions
// from egress.jsonl, and whether that log exists at all. Every failure degrades
// into a field (scope_error, audit_written=false) instead of an error response.
func (s *Server) taskEgress(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, 404, "task not found")
		return
	}
	resp := taskEgressResponse{
		SandboxMode: s.sandboxMode,
		Domains:     []string{},
		CIDRs:       []string{},
		Entries:     []sandbox.EgressLogEntry{},
	}
	pg := s.m.PG()
	info, scopeErr := taskSandboxRunInfoChecked(pg, s.m.dir, id)
	if scopeErr != nil {
		// Raw error text stays server-side; the card gets the generic label.
		log.Printf("[task %s] egress scope read failed: %v", id, scopeErr)
		resp.ScopeError = taskEgressScopeErrorLabel
	}
	if len(info.ScopeDomains) > 0 {
		resp.Domains = info.ScopeDomains
	}
	if len(info.ScopeCIDRs) > 0 {
		resp.CIDRs = info.ScopeCIDRs
	}
	resp.AllowRuleCount = countTaskAllowRules(pg, tid)
	// Applied-vs-approved: the approved fingerprint is computed from the scope
	// the panel would hand the proxy; the applied one comes from the runner's
	// live task state. Unknown (older runner, recovered containers) is reported
	// as an empty applied value, never as "in sync".
	resp.ApprovedScopeFP = sandbox.ScopeFingerprint(info.ScopeDomains, info.ScopeCIDRs, info.DenyRules)
	if s.sandboxClient != nil {
		if reporter, ok := s.sandboxClient.(interface {
			TaskState(context.Context, string) (sandbox.TaskStateResponse, error)
		}); ok {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
			state, serr := reporter.TaskState(ctx, id)
			cancel()
			if serr != nil {
				log.Printf("[task %s] egress applied state unavailable: %v", id, serr)
				resp.AppliedScopeErr = "applied scope unavailable"
			} else {
				resp.AppliedScopeFP = state.ScopePolicy
				resp.AppliedScopeAt = state.ScopeAppliedAt
				if scopeErr == nil && state.ProxyRunning && state.ScopePolicy != "" {
					inSync := state.ScopePolicy == resp.ApprovedScopeFP
					resp.ScopeInSync = &inSync
				}
			}
		}
	}
	resp.AuditWritten, resp.AuditSize, resp.AuditMTime, resp.Entries, resp.EntriesTruncated = tailEgressLog(s.m.dir, strconv.FormatInt(tid, 10))
	writeJSON(w, 200, resp)
}

// countTaskAllowRules reports the task's enabled allow rules that actually grant
// egress. Only these kinds are folded into the allowlist (server/sandbox.go);
// exact_url and the fuzzy kinds match tool-call interception, not connections.
// A read error counts as 0: the same error is already in the server log.
func countTaskAllowRules(pg *db.DB, tid int64) int {
	if pg == nil {
		return 0
	}
	var n int
	if err := pg.QueryRow(`SELECT count(*) FROM task_intercept_rules WHERE task_id=$1 AND enabled=true AND action='allow' AND kind IN ('exact_domain','domain_suffix','cidr','exact_ip')`, tid).Scan(&n); err != nil {
		return 0
	}
	return n
}

// POST /api/tasks/{id}/egress/reconcile {"confirm":true} - explicit operator
// action: run a no-op command in the task sandbox so the runner re-applies the
// approved egress scope (recreating the proxy when the policy changed). It cuts
// in-flight connections to hosts no longer approved, hence the confirmation.
func (s *Server) egressReconcileLock(taskID string) chan struct{} {
	v, _ := s.egressReconcileMu.LoadOrStore(taskID, make(chan struct{}, 1))
	return v.(chan struct{})
}

func (s *Server) taskEgressReconcile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if s.sandboxClient == nil {
		writeErr(w, http.StatusConflict, "no sandbox runner is configured")
		return
	}
	var body struct {
		Confirm bool `json:"confirm"`
	}
	if err := decode(w, r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !body.Confirm {
		writeErr(w, 400, "reconcile cuts in-flight connections when the policy changed; resend with confirm=true")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	// Serialize per-task egress reconciliation from scope read through runner
	// apply so an older reconcile request cannot overwrite a newer policy after
	// a revocation commits. Context-aware acquisition lets cancelled callers
	// exit instead of blocking behind another reconcile.
	gate := s.egressReconcileLock(id)
	select {
	case gate <- struct{}{}:
		defer func() { <-gate }()
	case <-ctx.Done():
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		writeErr(w, http.StatusGatewayTimeout, "timed out waiting for another egress reconcile")
		return
	}
	if err := ctx.Err(); err != nil {
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		writeErr(w, http.StatusGatewayTimeout, "timed out waiting for another egress reconcile")
		return
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Paused || lifecycle.Queued || isTerminalStatus(lifecycle.Status) || s.engine.IsPaused(id) {
		writeErr(w, http.StatusConflict, "task must be running to reconcile egress")
		return
	}
	info, serr := taskSandboxRunInfoChecked(s.m.PG(), s.m.dir, id)
	if serr != nil {
		log.Printf("[task %s] egress reconcile scope read failed: %v", id, serr)
		writeErr(w, 500, taskEgressScopeErrorLabel)
		return
	}
	// Admit the exec as a running-task operation: reject deleted, draining, or
	// paused tasks atomically, and compose task-pause cancellation into the
	// request-derived 60s context without losing its deadline.
	if s.engine != nil {
		if !s.engine.beginRunningTaskOperation(id) {
			writeErr(w, http.StatusConflict, "task must be running to reconcile egress")
			return
		}
		defer s.engine.decInflight(id)
		afterAdmit := t.lifecycleSnapshot()
		if afterAdmit.Paused || afterAdmit.Queued || isTerminalStatus(afterAdmit.Status) || s.engine.IsPaused(id) {
			writeErr(w, http.StatusConflict, "task must be running to reconcile egress")
			return
		}
		stopPause := context.AfterFunc(s.engine.execContextFor(context.Background(), id), cancel)
		defer stopPause()
	}
	// Carry the live capture state: an exec without it would rebuild the task's
	// egress proxy unchained and silently stop traffic capture. Capture off is
	// nil, which is exactly what the runner should keep.
	resp, err := s.sandboxClient.Exec(ctx, id, sandbox.ExecRequest{
		Argv: []string{"true"}, Workdir: "/workspace", TimeoutMS: 30000,
		ScopeDomains: info.ScopeDomains, ScopeCIDRs: info.ScopeCIDRs, DenyRules: info.DenyRules,
		PolicyRevision: info.PolicyRevision,
		Capture:        agent.SandboxCaptureForExec(),
	})
	if err != nil {
		writeErr(w, 502, "reconcile exec failed: "+err.Error())
		return
	}
	// A completed command with exit code 0 is the only success: the runner
	// re-applied the policy during the exec, so a failed or timed-out command
	// must not be reported as reconciled.
	if resp.ExitCode != 0 || resp.TimedOut {
		log.Printf("[task %s] egress reconcile exec did not succeed: exit=%d timed_out=%v stderr=%q", id, resp.ExitCode, resp.TimedOut, resp.Stderr)
		writeErr(w, 502, "reconcile exec did not succeed")
		return
	}
	if len(resp.DroppedScope) > 0 {
		log.Printf("[task %s] egress reconcile: runner dropped invalid scope entries: %v", id, resp.DroppedScope)
	}
	// The response distinguishes full application from a narrower allowlist:
	// dropped entries ran, but the applied policy is not the approved one. A
	// runner that does not explicitly acknowledge its filtering result is
	// unknown, not fully applied: an older runner logs drops without returning
	// them, so an absent list proves nothing.
	writeJSON(w, 200, map[string]any{
		"ok":                   true,
		"policy_fully_applied": resp.PolicyAcknowledged && !resp.PolicyStale && len(resp.DroppedScope) == 0,
		"policy_acknowledged":  resp.PolicyAcknowledged,
		"policy_stale":         resp.PolicyStale,
		"dropped_scope":        resp.DroppedScope,
	})
}

// tailEgressLog reads the newest-last records of <dataDir>/egress-audit/<id>/egress.jsonl,
// the proxy-written audit log (sandbox.DefaultAuditRoot is that same directory
// under the server's data dir). Any error leaves the log reported as unwritten
// so the caller can say the audit trail is missing.
func tailEgressLog(dataDir, taskID string) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	return tailEgressLogN(dataDir, taskID, egressMaxEntries)
}

// tailEgressLogN is tailEgressLog keeping at most maxEntries records.
func tailEgressLogN(dataDir, taskID string, maxEntries int) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	entries = []sandbox.EgressLogEntry{}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	// The audit subtree is writable by the worker's container user, so a
	// symlink here could point the panel at any other file in the data root.
	// Lstat does not follow the final component: links and non-regular files
	// are not audit logs.
	lfi, err := root.Lstat(rel)
	if err != nil || !lfi.Mode().IsRegular() {
		return
	}
	f, err := root.Open(rel)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return
	}
	written = true
	size = fi.Size()
	mtime = fi.ModTime().UTC().Format(time.RFC3339)
	off := int64(0)
	if size > egressTailBytes {
		off = size - egressTailBytes
		truncated = true
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	buf, err := io.ReadAll(io.LimitReader(f, egressTailBytes))
	if err != nil {
		return
	}
	if off > 0 {
		// The window may start mid-line: drop the partial record before it.
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return
		}
		buf = buf[i+1:]
	}
	for _, line := range bytes.Split(buf, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		entries = append(entries, e)
	}
	if len(entries) > maxEntries {
		entries = entries[len(entries)-maxEntries:]
		truncated = true
	}
	return
}

// egressAuditCursor tracks how much of one task's egress.jsonl has been read.
// A cursor that first observes an existing file starts at its current end, so
// a server restart never replays old audit lines as fresh target-health
// failures. If the file was absent when first polled, it is a newly created
// live log: it is read from offset zero as soon as the proxy creates it.
type egressAuditCursor struct {
	offset      int64
	info        os.FileInfo
	initialized bool
	pendingNew  bool
	// discard skips the rest of an oversized line whose prefix was already
	// consumed, until its terminating newline, so a later suffix is never parsed.
	discard bool
}

// newStartupEgressCursor captures the current end of an existing audit log
// before a restored/startup task runs, so its first scan skips only history
// that existed at startup and still reads every new record. A log absent at
// startup stays pendingNew and is read from offset zero when created.
func newStartupEgressCursor(dataDir, taskID string) *egressAuditCursor {
	cur := &egressAuditCursor{}
	if strings.TrimSpace(dataDir) == "" || strings.TrimSpace(taskID) == "" {
		return cur
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return cur
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	lfi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			cur.pendingNew = true
		}
		return cur
	}
	if !lfi.Mode().IsRegular() {
		return cur
	}
	f, err := root.Open(rel)
	if err != nil {
		return cur
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return cur
	}
	cur.info = fi
	cur.offset = fi.Size()
	cur.initialized = true
	return cur
}

// readNewEgressLog reads complete JSONL records appended to
// <dataDir>/egress-audit/<taskID>/egress.jsonl since cur.offset. A partial
// trailing line stays unread until its newline arrives. The audit subtree is
// writable by the worker container user, so the same Lstat + os.Root rules as
// tailEgressLogN apply: links and non-regular files are refused.
func readNewEgressLog(dataDir, taskID string, cur *egressAuditCursor) ([]sandbox.EgressLogEntry, error) {
	if cur == nil {
		return nil, errors.New("nil egress audit cursor")
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	rel := filepath.Join("egress-audit", taskID, "egress.jsonl")
	lfi, err := root.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			// Known absent before any record: when the proxy creates this file,
			// read it from offset zero instead of skipping the first poll window.
			cur.initialized = false
			cur.pendingNew = true
			cur.offset = 0
			cur.info = nil
			cur.discard = false
		}
		return nil, err
	}
	if !lfi.Mode().IsRegular() {
		return nil, errors.New("egress audit is not a regular file")
	}
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("egress audit is not a regular file")
	}
	if !cur.initialized || cur.info == nil || !os.SameFile(cur.info, fi) || fi.Size() < cur.offset {
		if cur.pendingNew || (cur.initialized && (cur.info == nil || !os.SameFile(cur.info, fi) || fi.Size() < cur.offset)) {
			cur.offset = 0
		} else {
			// Existing historical file at startup: suppress records written before
			// this reader existed.
			cur.offset = fi.Size()
		}
		cur.discard = false
		cur.info = fi
		cur.initialized = true
		cur.pendingNew = false
		if cur.offset >= fi.Size() {
			return nil, nil
		}
	}
	cur.info = fi
	if fi.Size() == cur.offset {
		return nil, nil
	}
	if _, err := f.Seek(cur.offset, io.SeekStart); err != nil {
		return nil, err
	}
	const maxScan = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(f, maxScan))
	if err != nil {
		return nil, err
	}
	if cur.discard {
		i := bytes.IndexByte(raw, '\n')
		if i < 0 {
			cur.offset += int64(len(raw))
			return nil, nil
		}
		cur.offset += int64(i + 1)
		cur.discard = false
		raw = raw[i+1:]
	}
	var entries []sandbox.EgressLogEntry
	consumed := 0
	for {
		i := bytes.IndexByte(raw[consumed:], '\n')
		if i < 0 {
			break
		}
		line := raw[consumed : consumed+i]
		consumed += i + 1
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		entries = append(entries, e)
	}
	if consumed == 0 && len(raw) == maxScan {
		// A single line longer than the scan window must not stall the cursor
		// forever: skip the oversized chunk and discard the rest of that line on
		// the next poll instead of parsing its suffix as a new record.
		cur.offset += int64(len(raw))
		cur.discard = true
		return entries, nil
	}
	cur.offset += int64(consumed)
	return entries, nil
}
