package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Bounds on the audit tail this endpoint reads. The file grows for the whole
// task lifetime, so the reader must not load it whole.
const (
	egressTailBytes  = 256 << 10
	egressMaxEntries = 100
	// egressStartScanBytes bounds the look-back for the newest proxy_start
	// before the tail window, for a long log whose window holds none.
	egressStartScanBytes = 1 << 20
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
	AuditWritten     bool                     `json:"audit_written"`
	AuditSize        int64                    `json:"audit_size"`
	AuditMTime       string                   `json:"audit_mtime"`
	Entries          []sandbox.EgressLogEntry `json:"entries"`
	EntriesTruncated bool                     `json:"entries_truncated"`
	// ProxyStarts counts the proxy_start lifecycle records in the read window;
	// ProxyStartsPartial is true when that window is not the whole file, so the
	// count is a lower bound. LastProxyStart is the newest proxy_start in the
	// file: taken from the window, else from up to egressStartScanBytes before
	// it (null when none). ProxyStartUnknown is true when none was found but
	// the look-back did not reach the start of the file. Lifecycle records are
	// never part of Entries.
	ProxyStarts        int                            `json:"proxy_starts"`
	LastProxyStart     *sandbox.EgressLifecycleRecord `json:"last_proxy_start"`
	ProxyStartsPartial bool                           `json:"proxy_starts_partial"`
	ProxyStartUnknown  bool                           `json:"proxy_start_unknown"`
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
	tail := readEgressTail(s.m.dir, strconv.FormatInt(tid, 10), egressMaxEntries, true)
	resp.AuditWritten, resp.AuditSize, resp.AuditMTime, resp.Entries, resp.EntriesTruncated = tail.written, tail.size, tail.mtime, tail.entries, tail.truncated
	resp.ProxyStarts, resp.LastProxyStart = tail.proxyStarts, tail.lastProxyStart
	resp.ProxyStartsPartial, resp.ProxyStartUnknown = tail.proxyStartsPartial, tail.proxyStartUnknown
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

// egressTail is what readEgressTail found in a task's audit log.
type egressTail struct {
	written   bool
	size      int64
	mtime     string
	entries   []sandbox.EgressLogEntry
	truncated bool
	// proxyStarts counts the proxy_start lifecycle records in the read window
	// (a lower bound when proxyStartsPartial) and lastProxyStart is the newest
	// proxy_start found (taskEgressResponse); lifecycle records are not entries.
	proxyStarts        int
	lastProxyStart     *sandbox.EgressLifecycleRecord
	proxyStartsPartial bool
	proxyStartUnknown  bool
}

// tailEgressLogN reads the newest-last connection records of
// <dataDir>/egress-audit/<id>/egress.jsonl, keeping at most maxEntries.
// Lifecycle records are left out (readEgressTail).
func tailEgressLogN(dataDir, taskID string, maxEntries int) (written bool, size int64, mtime string, entries []sandbox.EgressLogEntry, truncated bool) {
	t := readEgressTail(dataDir, taskID, maxEntries, false)
	return t.written, t.size, t.mtime, t.entries, t.truncated
}

// readEgressTail reads the newest-last records of <dataDir>/egress-audit/<id>/egress.jsonl,
// the proxy-written audit log (sandbox.DefaultAuditRoot is that same directory
// under the server's data dir), keeping at most maxEntries connection records.
// A record with an event (proxy_start, proxy_stop) is a lifecycle record: it is
// counted, not listed, so the connection list and its counts are unchanged.
// With lookBack, a window without a proxy_start is followed by a bounded look
// back for the newest one before it (lastProxyStartBefore).
// Any error leaves the log reported as unwritten so the caller can say the
// audit trail is missing.
func readEgressTail(dataDir, taskID string, maxEntries int, lookBack bool) (t egressTail) {
	t.entries = []sandbox.EgressLogEntry{}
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
	t.written = true
	t.size = fi.Size()
	t.mtime = fi.ModTime().UTC().Format(time.RFC3339)
	off := int64(0)
	if t.size > egressTailBytes {
		off = t.size - egressTailBytes
		t.truncated = true
	}
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	buf, err := io.ReadAll(io.LimitReader(f, egressTailBytes))
	if err != nil {
		return
	}
	// windowStart is the file offset of the first whole line the window reads.
	windowStart := off
	if off > 0 {
		// The window may start mid-line: drop the partial record before it.
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return
		}
		buf = buf[i+1:]
		windowStart = off + int64(i) + 1
		t.proxyStartsPartial = true
	}
	defer func() {
		if t.lastProxyStart == nil && windowStart > 0 && lookBack {
			t.lastProxyStart, t.proxyStartUnknown = lastProxyStartBefore(f, windowStart)
		}
	}()
	for _, line := range bytes.Split(buf, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e sandbox.EgressLogEntry
		if json.Unmarshal(line, &e) != nil {
			continue
		}
		if e.Event != "" {
			if e.Event == sandbox.EgressEventProxyStart {
				var rec sandbox.EgressLifecycleRecord
				if json.Unmarshal(line, &rec) == nil {
					t.proxyStarts++
					t.lastProxyStart = &rec
				}
			}
			continue
		}
		t.entries = append(t.entries, e)
	}
	if len(t.entries) > maxEntries {
		t.entries = t.entries[len(t.entries)-maxEntries:]
		t.truncated = true
	}
	return
}

// lastProxyStartBefore returns the newest proxy_start record that ends before
// file offset end (a line boundary), looking back at most egressStartScanBytes.
// unknown is true when it found none without reaching the start of the file.
func lastProxyStartBefore(f io.ReaderAt, end int64) (rec *sandbox.EgressLifecycleRecord, unknown bool) {
	start := max(0, end-egressStartScanBytes)
	buf := make([]byte, end-start)
	if _, err := f.ReadAt(buf, start); err != nil {
		return nil, true
	}
	if start > 0 {
		// The look-back may start mid-line: that record is not whole.
		i := bytes.IndexByte(buf, '\n')
		if i < 0 {
			return nil, true
		}
		buf = buf[i+1:]
	}
	marker := []byte(`"` + sandbox.EgressEventProxyStart + `"`)
	for len(buf) > 0 {
		line := buf
		if i := bytes.LastIndexByte(buf[:len(buf)-1], '\n'); i >= 0 {
			line, buf = buf[i+1:], buf[:i+1]
		} else {
			buf = nil
		}
		if !bytes.Contains(line, marker) {
			continue
		}
		var r sandbox.EgressLifecycleRecord
		if json.Unmarshal(line, &r) == nil && r.Event == sandbox.EgressEventProxyStart {
			return &r, false
		}
	}
	return nil, start > 0
}
