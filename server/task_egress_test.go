package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func newEgressTestServer(dir string) *Server {
	return &Server{
		m:           &Manager{dir: dir, tasks: map[string]*Task{"7": {}}},
		sandboxMode: "required",
	}
}

func writeEgressLog(t *testing.T, dir, taskID string, lines []string) string {
	t.Helper()
	p := filepath.Join(dir, "egress-audit", taskID, "egress.jsonl")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func egressLine(i int) string {
	return fmt.Sprintf(`{"task_id":"7","ts":"2026-12-06T01:39:43Z","host":"h%d.example","port":443,"resolved_ip":"1.2.3.4","protocol":"https-connect","decision":"allow","bytes":%d}`, i, i)
}

func callTaskEgress(s *Server, id string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+id+"/egress", nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	s.taskEgress(rec, req)
	return rec
}

func decodeTaskEgress(t *testing.T, rec *httptest.ResponseRecorder) taskEgressResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp taskEgressResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if resp.Entries == nil {
		t.Fatalf("entries is null, want []: %s", rec.Body.String())
	}
	if body := rec.Body.String(); strings.Contains(body, os.TempDir()) {
		t.Fatalf("response leaked a filesystem path: %s", body)
	}
	return resp
}

func TestTaskEgressNoScope(t *testing.T) {
	dir := t.TempDir()
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.SandboxMode != "required" {
		t.Errorf("sandbox_mode=%q", resp.SandboxMode)
	}
	if resp.ScopeError == "" {
		t.Error("scope_error empty without a database")
	}
	if len(resp.Domains) != 0 || len(resp.CIDRs) != 0 {
		t.Errorf("scope=%v/%v, want empty", resp.Domains, resp.CIDRs)
	}
	if resp.AllowRuleCount != 0 {
		t.Errorf("allow_rule_count=%d", resp.AllowRuleCount)
	}
	if resp.AuditWritten || resp.AuditSize != 0 || resp.AuditMTime != "" {
		t.Errorf("missing audit log: written=%v size=%d mtime=%q", resp.AuditWritten, resp.AuditSize, resp.AuditMTime)
	}
	if len(resp.Entries) != 0 || resp.EntriesTruncated {
		t.Errorf("entries=%v truncated=%v, want empty/false", resp.Entries, resp.EntriesTruncated)
	}
}

// TestTaskEgressScopeErrorGeneric covers #1066: the raw scope-read error (for
// example Postgres error text) goes to the server log, and the response carries
// only the generic label.
func TestTaskEgressScopeErrorGeneric(t *testing.T) {
	dir := t.TempDir()
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })

	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.ScopeError != taskEgressScopeErrorLabel {
		t.Errorf("scope_error=%q, want the generic label %q", resp.ScopeError, taskEgressScopeErrorLabel)
	}
	if !strings.Contains(logs.String(), "no database") {
		t.Errorf("the raw scope error was not logged: %q", logs.String())
	}
}

func TestTaskEgressEntries(t *testing.T) {
	dir := t.TempDir()
	p := writeEgressLog(t, dir, "7", []string{egressLine(1), egressLine(2), egressLine(3)})
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if !resp.AuditWritten || resp.AuditSize != fi.Size() {
		t.Fatalf("written=%v size=%d want %d", resp.AuditWritten, resp.AuditSize, fi.Size())
	}
	if _, err := time.Parse(time.RFC3339, resp.AuditMTime); err != nil {
		t.Errorf("audit_mtime=%q: %v", resp.AuditMTime, err)
	}
	if len(resp.Entries) != 3 {
		t.Fatalf("entries=%d, want 3: %+v", len(resp.Entries), resp.Entries)
	}
	for i, e := range resp.Entries {
		if want := fmt.Sprintf("h%d.example", i+1); e.Host != want {
			t.Errorf("entries[%d].host=%q, want %q (newest last)", i, e.Host, want)
		}
		if e.Decision != "allow" || e.Port != 443 || e.Bytes != int64(i+1) {
			t.Errorf("entries[%d]=%+v, want the stored record", i, e)
		}
	}
	if resp.EntriesTruncated {
		t.Error("entries_truncated=true for a small log")
	}
}

func TestTaskEgressTruncatesTail(t *testing.T) {
	dir := t.TempDir()
	const n = 2000 // comfortably past both 100 entries and 256 KiB
	lines := make([]string, n)
	for i := range lines {
		lines[i] = egressLine(i)
	}
	writeEgressLog(t, dir, "7", lines)
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if !resp.EntriesTruncated {
		t.Error("entries_truncated=false for an oversized log")
	}
	if len(resp.Entries) != egressMaxEntries {
		t.Fatalf("entries=%d, want %d", len(resp.Entries), egressMaxEntries)
	}
	// The tail is contiguous and ends at the newest record: a partial first
	// line in the read window must be dropped, not parsed.
	for i, e := range resp.Entries {
		if want := fmt.Sprintf("h%d.example", n-egressMaxEntries+i); e.Host != want {
			t.Fatalf("entries[%d].host=%q, want %q", i, e.Host, want)
		}
	}
}

func TestTaskEgressRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "tasks", "7", "worker-written.jsonl")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(egressLine(1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "egress-audit", "7", "egress.jsonl")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.AuditWritten || len(resp.Entries) != 0 || resp.AuditSize != 0 {
		t.Fatalf("symlinked log served: written=%v size=%d entries=%+v", resp.AuditWritten, resp.AuditSize, resp.Entries)
	}
}

func TestTaskEgressCanonicalTaskID(t *testing.T) {
	dir := t.TempDir()
	writeEgressLog(t, dir, "7", []string{egressLine(1)})
	s := newEgressTestServer(dir)
	s.m.tasks["007"] = &Task{}
	resp := decodeTaskEgress(t, callTaskEgress(s, "007"))
	if !resp.AuditWritten || len(resp.Entries) != 1 {
		t.Fatalf("written=%v entries=%d, want the task-7 log", resp.AuditWritten, len(resp.Entries))
	}
}

func TestTaskEgressBadID(t *testing.T) {
	s := newEgressTestServer(t.TempDir())
	for _, id := range []string{"abc", "0", "-3", ""} {
		if rec := callTaskEgress(s, id); rec.Code != http.StatusBadRequest {
			t.Errorf("id %q: status=%d, want 400", id, rec.Code)
		}
	}
}

func TestTaskEgressUnknownTask(t *testing.T) {
	if rec := callTaskEgress(newEgressTestServer(t.TempDir()), "8"); rec.Code != http.StatusNotFound {
		t.Errorf("status=%d, want 404", rec.Code)
	}
}

const (
	egressStartLine = `{"task_id":"7","ts":"2026-12-20T01:00:00Z","event":"proxy_start","proxy":"0123456789abcdef","seq":1,"domains":1,"cidrs":0,"never":3,"deny":0,"policy_sha256":"2a913e9556e39687bc2c5d140f54908764d234533ab69ab74bd642f2ff63d26a"}`
	egressDenyLine1 = `{"task_id":"7","ts":"2026-12-20T01:00:01Z","host":"127.0.0.1","port":3000,"resolved_ip":"127.0.0.1","protocol":"http","decision":"deny","bytes":0,"reason":"never_cidr","proxy":"0123456789abcdef","seq":2}`
	egressDenyLine2 = `{"task_id":"7","ts":"2026-12-20T01:00:02Z","host":"out.example","port":443,"resolved_ip":"","protocol":"https-connect","decision":"deny","bytes":0,"reason":"not_in_scope_domain","proxy":"0123456789abcdef","seq":3}`
)

// TestTaskEgressLifecycleRecordsCounted: a proxy_start record is counted into
// proxy_starts/last_proxy_start and kept out of entries, so the connection list
// holds only the two denials.
func TestTaskEgressLifecycleRecordsCounted(t *testing.T) {
	dir := t.TempDir()
	writeEgressLog(t, dir, "7", []string{egressStartLine, egressDenyLine1, egressDenyLine2})
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if len(resp.Entries) != 2 {
		t.Fatalf("entries=%d, want 2: %+v", len(resp.Entries), resp.Entries)
	}
	want := []sandbox.EgressLogEntry{
		{TaskID: "7", TS: "2026-12-20T01:00:01Z", Host: "127.0.0.1", Port: 3000, ResolvedIP: "127.0.0.1", Protocol: "http", Decision: "deny", Reason: "never_cidr", Proxy: "0123456789abcdef", Seq: 2},
		{TaskID: "7", TS: "2026-12-20T01:00:02Z", Host: "out.example", Port: 443, Protocol: "https-connect", Decision: "deny", Reason: "not_in_scope_domain", Proxy: "0123456789abcdef", Seq: 3},
	}
	for i := range want {
		if resp.Entries[i] != want[i] {
			t.Errorf("entries[%d]=%+v, want %+v", i, resp.Entries[i], want[i])
		}
	}
	if resp.ProxyStarts != 1 {
		t.Fatalf("proxy_starts=%d, want 1", resp.ProxyStarts)
	}
	ls := resp.LastProxyStart
	if ls == nil || ls.EgressLifecycleFields == nil {
		t.Fatalf("last_proxy_start=%+v, want the start record", ls)
	}
	wantFields := sandbox.EgressLifecycleFields{Domains: 1, CIDRs: 0, Never: 3, Deny: 0, PolicySHA256: "2a913e9556e39687bc2c5d140f54908764d234533ab69ab74bd642f2ff63d26a"}
	if ls.TaskID != "7" || ls.TS != "2026-12-20T01:00:00Z" || ls.Event != "proxy_start" || ls.Proxy != "0123456789abcdef" || ls.Seq != 1 || *ls.EgressLifecycleFields != wantFields {
		t.Fatalf("last_proxy_start=%+v %+v", *ls, *ls.EgressLifecycleFields)
	}
	if resp.EntriesTruncated {
		t.Error("entries_truncated=true for a small log")
	}
	// The denial scan reads the same tail and must not see lifecycle records.
	if _, _, _, entries, _ := tailEgressLogN(dir, "7", egressDenialScanEntries); len(entries) != 2 {
		t.Fatalf("tailEgressLogN entries=%d, want 2", len(entries))
	}
}

// TestTaskEgressOldFormatLinesStillParse is the twin: records written before
// reason/proxy/seq/event existed are listed as connection records with those
// fields empty, and no lifecycle record means proxy_starts 0 and a null
// last_proxy_start.
func TestTaskEgressOldFormatLinesStillParse(t *testing.T) {
	dir := t.TempDir()
	writeEgressLog(t, dir, "7", []string{egressLine(1), egressDenyLine1})
	rec := callTaskEgress(newEgressTestServer(dir), "7")
	resp := decodeTaskEgress(t, rec)
	if len(resp.Entries) != 2 {
		t.Fatalf("entries=%d, want 2", len(resp.Entries))
	}
	wantOld := sandbox.EgressLogEntry{TaskID: "7", TS: "2026-12-06T01:39:43Z", Host: "h1.example", Port: 443, ResolvedIP: "1.2.3.4", Protocol: "https-connect", Decision: "allow", Bytes: 1}
	if resp.Entries[0] != wantOld {
		t.Fatalf("old-format entry=%+v, want %+v", resp.Entries[0], wantOld)
	}
	if resp.Entries[1].Reason != "never_cidr" || resp.Entries[1].Seq != 2 {
		t.Fatalf("new-format entry=%+v", resp.Entries[1])
	}
	if resp.ProxyStarts != 0 || resp.LastProxyStart != nil {
		t.Fatalf("proxy_starts=%d last=%+v, want 0 and null", resp.ProxyStarts, resp.LastProxyStart)
	}
	if !strings.Contains(rec.Body.String(), `"proxy_starts":0,"last_proxy_start":null,"proxy_starts_partial":false,"proxy_start_unknown":false`) {
		t.Fatalf("body lacks the explicit zero/null lifecycle fields: %s", rec.Body.String())
	}
}

// paddedEgressLine is a valid connection record of exactly n bytes.
func paddedEgressLine(t *testing.T, n int) string {
	t.Helper()
	base := `{"task_id":"7","ts":"2026-12-06T01:39:43Z","host":"","port":443,"resolved_ip":"1.2.3.4","protocol":"https-connect","decision":"allow","bytes":0}`
	if n < len(base) {
		t.Fatalf("padded line of %d bytes is shorter than the %d-byte base", n, len(base))
	}
	return strings.Replace(base, `"host":""`, `"host":"`+strings.Repeat("p", n-len(base))+`"`, 1)
}

// fillerLines returns connection lines totalling exactly n bytes with their
// newlines.
func fillerLines(t *testing.T, n int) []string {
	t.Helper()
	var out []string
	for i := 0; n > 0; i++ {
		l := egressLine(i)
		if n-(len(l)+1) < 300 {
			l = paddedEgressLine(t, n-1)
		}
		out = append(out, l)
		n -= len(l) + 1
	}
	return out
}

// wantLastProxyStart checks the response's last_proxy_start is egressStartLine.
func wantLastProxyStart(t *testing.T, resp taskEgressResponse) {
	t.Helper()
	ls := resp.LastProxyStart
	if ls == nil || ls.EgressLifecycleFields == nil {
		t.Fatalf("last_proxy_start=%+v, want the start record", ls)
	}
	wantFields := sandbox.EgressLifecycleFields{Domains: 1, CIDRs: 0, Never: 3, Deny: 0, PolicySHA256: "2a913e9556e39687bc2c5d140f54908764d234533ab69ab74bd642f2ff63d26a"}
	if ls.TaskID != "7" || ls.TS != "2026-12-20T01:00:00Z" || ls.Event != "proxy_start" || ls.Proxy != "0123456789abcdef" || ls.Seq != 1 || ls.Reason != "" || *ls.EgressLifecycleFields != wantFields {
		t.Fatalf("last_proxy_start=%+v %+v", *ls, *ls.EgressLifecycleFields)
	}
}

// lifecycleFlags checks proxy_starts, proxy_starts_partial and
// proxy_start_unknown.
func lifecycleFlags(t *testing.T, resp taskEgressResponse, starts int, partial, unknown bool) {
	t.Helper()
	if resp.ProxyStarts != starts || resp.ProxyStartsPartial != partial || resp.ProxyStartUnknown != unknown {
		t.Fatalf("proxy_starts=%d partial=%t unknown=%t, want %d %t %t", resp.ProxyStarts, resp.ProxyStartsPartial, resp.ProxyStartUnknown, starts, partial, unknown)
	}
}

// TestTaskEgressProxyStartBeforeWindow: on a log longer than the tail window
// whose only proxy_start lies before the window, last_proxy_start still names
// it (look-back), and proxy_starts counts the window (0), marked partial.
func TestTaskEgressProxyStartBeforeWindow(t *testing.T) {
	dir := t.TempDir()
	lines := append([]string{egressLine(0), egressStartLine}, fillerLines(t, egressTailBytes+64<<10)...)
	writeEgressLog(t, dir, "7", lines)
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	wantLastProxyStart(t, resp)
	lifecycleFlags(t, resp, 0, true, false)
}

// TestTaskEgressProxyStartStraddlingWindow: the window starts inside the
// proxy_start line, so the window drops it as partial; the look-back must
// still read it whole.
func TestTaskEgressProxyStartStraddlingWindow(t *testing.T) {
	dir := t.TempDir()
	// Everything after the start line is egressTailBytes-20 bytes, so the
	// window starts 20 bytes before the end of the start line.
	lines := append([]string{egressLine(0), egressStartLine}, fillerLines(t, egressTailBytes-20)...)
	writeEgressLog(t, dir, "7", lines)
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	wantLastProxyStart(t, resp)
	lifecycleFlags(t, resp, 0, true, false)
}

// TestTaskEgressProxyStartInLongWindow is the in-window twin on a long log:
// the proxy_start near the end is counted and named.
func TestTaskEgressProxyStartInLongWindow(t *testing.T) {
	dir := t.TempDir()
	lines := append(fillerLines(t, egressTailBytes+64<<10), egressStartLine, egressDenyLine1)
	writeEgressLog(t, dir, "7", lines)
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	wantLastProxyStart(t, resp)
	lifecycleFlags(t, resp, 1, true, false)
}

// TestTaskEgressProxyStartBeyondLookBack: a proxy_start further back than the
// window plus the look-back is not found, and the response says it is
// unknown rather than absent.
func TestTaskEgressProxyStartBeyondLookBack(t *testing.T) {
	dir := t.TempDir()
	lines := append([]string{egressStartLine}, fillerLines(t, egressTailBytes+egressStartScanBytes+64<<10)...)
	writeEgressLog(t, dir, "7", lines)
	rec := callTaskEgress(newEgressTestServer(dir), "7")
	resp := decodeTaskEgress(t, rec)
	if resp.LastProxyStart != nil {
		t.Fatalf("last_proxy_start=%+v, want null", resp.LastProxyStart)
	}
	lifecycleFlags(t, resp, 0, true, true)
	if !strings.Contains(rec.Body.String(), `"proxy_starts":0,"last_proxy_start":null,"proxy_starts_partial":true,"proxy_start_unknown":true`) {
		t.Fatal("body lacks the lifecycle fields proxy_starts 0, null, partial true, unknown true")
	}
}

// TestTaskEgressNoProxyStartLookBackReachesStart is the twin of the unknown
// case: a long log with no proxy_start at all, short enough for the look-back
// to reach the file start, reports none (null) and not unknown.
func TestTaskEgressNoProxyStartLookBackReachesStart(t *testing.T) {
	dir := t.TempDir()
	writeEgressLog(t, dir, "7", fillerLines(t, egressTailBytes+64<<10))
	resp := decodeTaskEgress(t, callTaskEgress(newEgressTestServer(dir), "7"))
	if resp.LastProxyStart != nil {
		t.Fatalf("last_proxy_start=%+v, want null", resp.LastProxyStart)
	}
	lifecycleFlags(t, resp, 0, true, false)
}
