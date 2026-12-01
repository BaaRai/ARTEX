package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// tasksSandboxClient is a stub runner client that also lists tasks.
type tasksSandboxClient struct {
	stubSandboxClient
	tasks      sandbox.TasksResponse
	tasksErr   error
	tasksCalls int
}

func (c *tasksSandboxClient) Tasks(context.Context) (sandbox.TasksResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.tasksCalls++
	return c.tasks, c.tasksErr
}

func getOverview(t *testing.T, s *Server) (sandboxOverviewDTO, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	s.sandboxOverview(rec, httptest.NewRequest(http.MethodGet, "/api/sandbox/overview", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("overview code = %d body = %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type = %q", ct)
	}
	var out sandboxOverviewDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v: %s", err, rec.Body.String())
	}
	return out, rec.Body.String()
}

func egressLine(host, decision string, n int64) string {
	raw, _ := json.Marshal(sandbox.EgressLogEntry{
		TaskID: "ignored", TS: "2026-11-30T10:00:00Z", Host: host, Port: 443,
		ResolvedIP: "93.184.216.34", Protocol: "connect", Decision: decision, Bytes: n,
	})
	return string(raw) + "\n"
}

func writeAudit(t *testing.T, root, taskID, content string) string {
	t.Helper()
	dir := filepath.Join(root, taskID)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, sandboxEgressFile)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func readTail(t *testing.T, root, taskID string) sandboxEgressDTO {
	t.Helper()
	r, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	return readEgressTail(r, taskID)
}

func healthyClient(tasks ...sandbox.TaskStatus) *tasksSandboxClient {
	return &tasksSandboxClient{
		stubSandboxClient: stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true, Workers: len(tasks), Version: "v-test"}},
		tasks:             sandbox.TasksResponse{Backend: sandbox.BackendKubernetes, Supported: true, Namespace: "artex", Tasks: tasks},
	}
}

func TestSandboxOverviewRequiresAuth(t *testing.T) {
	s := &Server{jwtKey: []byte("0123456789abcdef0123456789abcdef"), sandboxMode: sandbox.ModeRequired}
	client := healthyClient(sandbox.TaskStatus{TaskID: "1"})
	s.sandboxClient = client
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/sandbox/overview", s.sandboxOverview)
	h := s.requireAuth(mux)

	for name, hdr := range map[string]string{"none": "", "garbage": "Bearer not-a-jwt", "basic": "Basic QVJURVg6eA=="} {
		r := httptest.NewRequest(http.MethodGet, "/api/sandbox/overview", nil)
		if hdr != "" {
			r.Header.Set("Authorization", hdr)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "tasks") {
			t.Fatalf("%s: code = %d body = %s", name, rec.Code, rec.Body.String())
		}
	}
	other, _ := signJWT([]byte("another-key-another-key-another-k"))
	r := httptest.NewRequest(http.MethodGet, "/api/sandbox/overview", nil)
	r.Header.Set("Authorization", "Bearer "+other)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("token signed with another key: code = %d", rec.Code)
	}
	if client.tasksCalls != 0 {
		t.Fatalf("runner was queried %d times for unauthenticated requests", client.tasksCalls)
	}

	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet, "/api/sandbox/overview", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"task_id":"1"`) {
		t.Fatalf("authenticated: code = %d body = %s", rec.Code, rec.Body.String())
	}
}

// TestSandboxOverviewRouteRegistered guards the wiring in Handler(): the route
// must be on the main mux, which requireAuth wraps.
func TestSandboxOverviewRouteRegistered(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `mux.HandleFunc("GET /api/sandbox/overview", s.sandboxOverview)`) {
		t.Fatal("GET /api/sandbox/overview is not registered in Handler()")
	}
}

func TestSandboxOverviewSandboxOff(t *testing.T) {
	for _, mode := range []string{sandbox.ModeOff, ""} {
		client := healthyClient(sandbox.TaskStatus{TaskID: "1"})
		s := &Server{sandboxMode: mode, sandboxClient: client}
		out, raw := getOverview(t, s)
		if out.Mode != sandbox.ModeOff || out.Runner.Configured || out.Runner.OK || out.StatusSupported || len(out.Tasks) != 0 {
			t.Fatalf("mode %q: %+v", mode, out)
		}
		if !strings.Contains(raw, `"tasks":[]`) {
			t.Fatalf("tasks must be [] not null: %s", raw)
		}
		if client.tasksCalls != 0 {
			t.Fatal("runner queried while the sandbox is off")
		}
	}
	// required but no client configured (nil interface).
	out, _ := getOverview(t, &Server{sandboxMode: sandbox.ModeRequired})
	if out.Mode != sandbox.ModeRequired || out.Runner.Configured || len(out.Tasks) != 0 {
		t.Fatalf("no client: %+v", out)
	}
}

func TestSandboxOverviewRunnerDown(t *testing.T) {
	cases := []struct {
		name      string
		healthErr error
		wantErr   string
		wantTasks int // Tasks() calls
	}{
		{"unreachable", fmt.Errorf("%w: dial tcp 10.0.0.9:8789: connection refused", sandbox.ErrRunnerUnavailable), "unreachable", 0},
		{"unauthorized", fmt.Errorf("%w: invalid bearer token", sandbox.ErrUnauthorized), "unauthorized", 0},
		{"backend down", fmt.Errorf("%w: {}", sandbox.ErrDockerUnavailable), "backend_unavailable", 1},
	}
	for _, tc := range cases {
		client := healthyClient(sandbox.TaskStatus{TaskID: "1"})
		client.health = sandbox.HealthResponse{}
		client.healthEr = tc.healthErr
		client.tasksErr = tc.healthErr
		s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client}
		out, raw := getOverview(t, s)
		if !out.Runner.Configured || out.Runner.OK || out.Runner.Error != tc.wantErr || len(out.Tasks) != 0 || out.StatusSupported {
			t.Fatalf("%s: %+v", tc.name, out)
		}
		if client.tasksCalls != tc.wantTasks {
			t.Fatalf("%s: Tasks calls = %d, want %d", tc.name, client.tasksCalls, tc.wantTasks)
		}
		// Raw runner errors (addresses, bodies) never reach the browser.
		if strings.Contains(raw, "10.0.0.9") || strings.Contains(raw, "bearer") {
			t.Fatalf("%s: overview leaks the raw runner error: %s", tc.name, raw)
		}
	}

	// Healthy runner whose task list fails, and one that predates the endpoint.
	for err, want := range map[error]string{
		fmt.Errorf("%w: HTTP 500", sandbox.ErrRunnerUnavailable):  "unreachable",
		fmt.Errorf("%w: 404 page not found", sandbox.ErrNotFound): "unsupported",
	} {
		client := healthyClient()
		client.tasksErr = err
		out, _ := getOverview(t, &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client})
		if !out.Runner.OK || out.Runner.Version != "v-test" || out.StatusError != want || out.StatusSupported || len(out.Tasks) != 0 {
			t.Fatalf("tasks err %v: %+v", err, out)
		}
	}

	// A client without the optional Tasks capability, and a backend without Status.
	out, _ := getOverview(t, &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: &stubSandboxClient{health: sandbox.HealthResponse{OK: true, Docker: true}}})
	if !out.Runner.OK || out.StatusError != "unsupported" || out.StatusSupported {
		t.Fatalf("client without Tasks: %+v", out)
	}
	client := healthyClient()
	client.tasks.Supported = false
	out, _ = getOverview(t, &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client})
	if out.StatusSupported || out.StatusError != "unsupported" {
		t.Fatalf("backend without Status: %+v", out)
	}

	// health ok=false without an error.
	client = healthyClient()
	client.health = sandbox.HealthResponse{OK: false, Docker: false, Version: "v"}
	out, _ = getOverview(t, &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client})
	if out.Runner.OK || out.Runner.BackendOK || out.Runner.Error != "" {
		t.Fatalf("unhealthy: %+v", out.Runner)
	}
}

func TestSandboxOverviewTasksAndEgress(t *testing.T) {
	root := t.TempDir()
	writeAudit(t, root, "1", egressLine("example.com", "deny", 0)+egressLine("api.example.org", "allow", 1234)+egressLine("evil.test", "deny", 0))
	client := healthyClient(
		sandbox.TaskStatus{
			TaskID: "1", Tracked: true,
			Worker:          sandbox.ComponentStatus{Name: "artex-w-a", State: "Running", Ready: true, Node: "n1", StartedAt: "2026-11-30T09:00:00Z"},
			Proxy:           sandbox.ComponentStatus{Name: "artex-p-a", State: "Running", Ready: true},
			ProxyIP:         "10.43.0.5",
			ScopeDomains:    []string{"example.org"},
			NetworkPolicies: []string{"artex-w-a", "artex-p-a"},
		},
		sandbox.TaskStatus{TaskID: "2", Worker: sandbox.ComponentStatus{Name: "artex-w-b", State: "Pending"}, Proxy: sandbox.ComponentStatus{Name: "artex-p-b", State: sandbox.StateMissing}},
	)
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client, auditRoot: root}
	out, raw := getOverview(t, s)

	if out.Mode != sandbox.ModeRequired || !out.Runner.Configured || !out.Runner.OK || !out.Runner.BackendOK || out.Runner.Workers != 2 || out.Runner.Version != "v-test" {
		t.Fatalf("runner = %+v", out.Runner)
	}
	if out.Backend != sandbox.BackendKubernetes || out.Namespace != "artex" || !out.StatusSupported || out.StatusError != "" || out.TasksTruncated {
		t.Fatalf("overview = %+v", out)
	}
	if _, err := time.Parse(time.RFC3339, out.GeneratedAt); err != nil {
		t.Fatalf("generated_at = %q", out.GeneratedAt)
	}
	if len(out.Tasks) != 2 {
		t.Fatalf("tasks = %+v", out.Tasks)
	}
	t1 := out.Tasks[0]
	if t1.TaskID != "1" || !t1.Worker.Ready || t1.Worker.Node != "n1" || t1.ProxyIP != "10.43.0.5" || len(t1.NetworkPolicies) != 2 {
		t.Fatalf("task 1 = %+v", t1)
	}
	if !t1.Egress.Available || t1.Egress.Allow != 1 || t1.Egress.Deny != 2 || t1.Egress.Truncated || len(t1.Egress.Entries) != 3 {
		t.Fatalf("task 1 egress = %+v", t1.Egress)
	}
	// Oldest first, as written.
	if e := t1.Egress.Entries[1]; e.Host != "api.example.org" || e.Decision != "allow" || e.Bytes != 1234 || e.Port != 443 || e.Protocol != "connect" || e.ResolvedIP != "93.184.216.34" || e.TS == "" {
		t.Fatalf("entry = %+v", e)
	}
	t2 := out.Tasks[1]
	if t2.Egress.Available || t2.Egress.Allow != 0 || t2.Egress.Deny != 0 || t2.Egress.Entries == nil {
		t.Fatalf("task 2 egress = %+v", t2.Egress)
	}
	// Lists are arrays even when empty, and the flattened task keeps its wire names.
	for _, want := range []string{`"scope_cidrs":[]`, `"entries":[]`, `"task_id":"2"`, `"worker":{"name":"artex-w-b","state":"Pending","ready":false}`} {
		if !strings.Contains(raw, want) {
			t.Fatalf("overview is missing %s: %s", want, raw)
		}
	}
	// The per-line task_id is not echoed (the directory is authoritative).
	if strings.Contains(raw, "ignored") {
		t.Fatalf("entry task_id leaked: %s", raw)
	}
}

func TestSandboxOverviewMissingAuditRoot(t *testing.T) {
	for _, root := range []string{"", filepath.Join(t.TempDir(), "does-not-exist")} {
		s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: healthyClient(sandbox.TaskStatus{TaskID: "1"}), auditRoot: root}
		out, _ := getOverview(t, s)
		if len(out.Tasks) != 1 || out.Tasks[0].Egress.Available || out.Tasks[0].Egress.Entries == nil {
			t.Fatalf("root %q: %+v", root, out.Tasks)
		}
	}
}

// TestSandboxAuditRootHonoursEnv: the panel reads the egress logs where
// ARTEX_AUDIT_ROOT says, like the runner, and <data>/egress-audit without it.
func TestSandboxAuditRootHonoursEnv(t *testing.T) {
	data := t.TempDir()
	t.Setenv(sandbox.EnvAuditRoot, "")
	if got := sandboxAuditRoot(data); got != filepath.Join(data, "egress-audit") {
		t.Fatalf("default audit root = %q", got)
	}
	custom := filepath.Join(t.TempDir(), "audit")
	t.Setenv(sandbox.EnvAuditRoot, " "+custom+"/ ")
	if got := sandboxAuditRoot(data); got != custom {
		t.Fatalf("audit root with %s = %q", sandbox.EnvAuditRoot, got)
	}
	// End to end through the handler: logs under the custom root are read.
	writeAudit(t, custom, "7", egressLine("custom.test", "allow", 1))
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: healthyClient(sandbox.TaskStatus{TaskID: "7"}), auditRoot: sandboxAuditRoot(data)}
	out, _ := getOverview(t, s)
	if len(out.Tasks) != 1 || !out.Tasks[0].Egress.Available || out.Tasks[0].Egress.Allow != 1 {
		t.Fatalf("custom audit root not read: %+v", out.Tasks)
	}
}

func TestSandboxOverviewHostileTaskIDs(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "egress-audit")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// Files a traversal would reach if an id were joined into a path unchecked.
	secret := egressLine("SECRET-OUTSIDE", "allow", 1)
	writeAudit(t, base, "outside", secret)
	if err := os.WriteFile(filepath.Join(base, sandboxEgressFile), []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, sandboxEgressFile), []byte(secret), 0o644); err != nil {
		t.Fatal(err)
	}
	writeAudit(t, root, "good", egressLine("ok.test", "allow", 1))

	hostile := []string{
		"", " ", ".", "..", "../outside", "..%2foutside", "good/../../outside", "/etc", filepath.Join(base, "outside"),
		"good/", "./good", "a..b", "-rf", ".hidden", "good\x00", "good\n", "a b", "töst", `..\outside`,
		strings.Repeat("a", 65), "good/egress.jsonl", "*", "~", " good", "good ", "\tgood", "good\r",
	}
	var tasks []sandbox.TaskStatus
	for _, id := range hostile {
		tasks = append(tasks, sandbox.TaskStatus{TaskID: id})
	}
	tasks = append(tasks, sandbox.TaskStatus{TaskID: "good"})
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: healthyClient(tasks...), auditRoot: root}
	out, raw := getOverview(t, s)
	if len(out.Tasks) != 1 || out.Tasks[0].TaskID != "good" || out.Tasks[0].Egress.Allow != 1 {
		t.Fatalf("hostile ids were not dropped: %s", raw)
	}
	if strings.Contains(raw, "SECRET-OUTSIDE") {
		t.Fatalf("overview read a file outside the audit root: %s", raw)
	}
	// The reader itself refuses them too, independent of the handler's filter.
	for _, id := range hostile {
		if got := readTail(t, root, id); got.Available || len(got.Entries) != 0 {
			t.Fatalf("readEgressTail(%q) = %+v", id, got)
		}
	}
	if got := readEgressTail(nil, "good"); got.Available || got.Entries == nil {
		t.Fatalf("nil root = %+v", got)
	}
}

func TestSandboxOverviewRefusesSymlinks(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "egress-audit")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := egressLine("SECRET-OUTSIDE", "allow", 1)
	outsideFile := writeAudit(t, base, "outside", secret)
	insideFile := writeAudit(t, root, "real", egressLine("SECRET-OTHER-TASK", "allow", 1))

	mk := func(id string) string {
		d := filepath.Join(root, id)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		return d
	}
	link := func(target, name string) {
		if err := os.Symlink(target, name); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
	}
	// The task directory is a symlink out of the root (absolute and relative).
	link(filepath.Join(base, "outside"), filepath.Join(root, "dirabs"))
	link("../outside", filepath.Join(root, "dirrel"))
	// The task directory is a symlink to another task inside the root.
	link("real", filepath.Join(root, "dirinside"))
	// The log file is a symlink: out of the root, to /etc/passwd, to another task, dangling, and a loop.
	link(outsideFile, filepath.Join(mk("fileabs"), sandboxEgressFile))
	link("../../outside/"+sandboxEgressFile, filepath.Join(mk("filerel"), sandboxEgressFile))
	link("/etc/passwd", filepath.Join(mk("passwd"), sandboxEgressFile))
	link(insideFile, filepath.Join(mk("fileinside"), sandboxEgressFile))
	link("nowhere", filepath.Join(mk("dangling"), sandboxEgressFile))
	link(sandboxEgressFile, filepath.Join(mk("loop"), sandboxEgressFile))
	// The log "file" is a directory, and a FIFO (which must not block the handler).
	if err := os.MkdirAll(filepath.Join(mk("isdir"), sandboxEgressFile), 0o755); err != nil {
		t.Fatal(err)
	}
	fifoOK := syscall.Mkfifo(filepath.Join(mk("fifo"), sandboxEgressFile), 0o644) == nil

	ids := []string{"dirabs", "dirrel", "dirinside", "fileabs", "filerel", "passwd", "fileinside", "dangling", "loop", "isdir"}
	if fifoOK {
		ids = append(ids, "fifo")
	}
	var tasks []sandbox.TaskStatus
	for _, id := range append(ids, "real") {
		tasks = append(tasks, sandbox.TaskStatus{TaskID: id})
	}
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: healthyClient(tasks...), auditRoot: root}

	done := make(chan struct{})
	var out sandboxOverviewDTO
	var raw string
	go func() {
		defer close(done)
		out, raw = getOverview(t, s)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("overview blocked (FIFO or symlink loop)")
	}
	if len(out.Tasks) != len(ids)+1 {
		t.Fatalf("tasks = %d, want %d", len(out.Tasks), len(ids)+1)
	}
	for _, task := range out.Tasks {
		if task.TaskID == "real" {
			if !task.Egress.Available || task.Egress.Allow != 1 {
				t.Fatalf("real task egress = %+v", task.Egress)
			}
			continue
		}
		if task.Egress.Available || len(task.Egress.Entries) != 0 || task.Egress.Allow != 0 {
			t.Fatalf("task %s followed a symlink or read a non-regular file: %+v", task.TaskID, task.Egress)
		}
	}
	if strings.Contains(raw, "SECRET-OUTSIDE") || strings.Contains(raw, "root:") || strings.Count(raw, "SECRET-OTHER-TASK") != 1 {
		t.Fatalf("overview leaked through a symlink: %s", raw)
	}

	// The audit root itself being a symlink is the operator's choice and works.
	alias := filepath.Join(base, "alias")
	link(root, alias)
	if got := readTail(t, alias, "real"); !got.Available || got.Allow != 1 {
		t.Fatalf("symlinked audit root = %+v", got)
	}
}

func TestReadEgressTailBounds(t *testing.T) {
	root := t.TempDir()

	// More entries than the cap: only the last N are returned, counts cover the tail read.
	var sb strings.Builder
	for i := range 120 {
		d := "allow"
		if i%3 == 0 {
			d = "deny"
		}
		sb.WriteString(egressLine(fmt.Sprintf("h%03d.test", i), d, int64(i)))
	}
	writeAudit(t, root, "many", sb.String())
	got := readTail(t, root, "many")
	if len(got.Entries) != sandboxEgressMaxEntries || got.Truncated || got.Allow != 80 || got.Deny != 40 {
		t.Fatalf("many: entries=%d truncated=%v allow=%d deny=%d", len(got.Entries), got.Truncated, got.Allow, got.Deny)
	}
	if got.Entries[0].Host != "h070.test" || got.Entries[sandboxEgressMaxEntries-1].Host != "h119.test" {
		t.Fatalf("many: window = %s .. %s", got.Entries[0].Host, got.Entries[sandboxEgressMaxEntries-1].Host)
	}

	// A file far larger than the byte cap: only the tail is read.
	sb.Reset()
	line := egressLine("old.test", "allow", 1)
	total := (4 << 20) / len(line)
	for range total {
		sb.WriteString(line)
	}
	sb.WriteString(egressLine("newest.test", "deny", 0))
	p := writeAudit(t, root, "huge", sb.String())
	fi, _ := os.Stat(p)
	if fi.Size() < 4<<20 {
		t.Fatalf("test file is only %d bytes", fi.Size())
	}
	got = readTail(t, root, "huge")
	if !got.Available || !got.Truncated || len(got.Entries) != sandboxEgressMaxEntries {
		t.Fatalf("huge: %+v", got)
	}
	if got.Entries[len(got.Entries)-1].Host != "newest.test" {
		t.Fatalf("huge: last entry = %+v", got.Entries[len(got.Entries)-1])
	}
	// The counts can only cover what fits in the byte window.
	if max := sandboxEgressTailBytes/len(line) + 1; got.Allow+got.Deny > max || got.Allow+got.Deny < max/2 || got.Deny != 1 {
		t.Fatalf("huge: allow=%d deny=%d, window holds at most %d lines", got.Allow, got.Deny, max)
	}

	// The window starts mid-line: that partial line is dropped, not misparsed.
	// The padding ends in a JSON fragment that would parse if it were treated as a line start.
	frag := `{"decision":"allow","host":"PARTIAL"}` + "\n"
	pad := strings.Repeat("x", sandboxEgressTailBytes) // one oversized garbage line
	writeAudit(t, root, "partial", pad[:len(pad)-10]+frag+egressLine("after.test", "deny", 0))
	got = readTail(t, root, "partial")
	if !got.Truncated || got.Allow != 0 || got.Deny != 1 || len(got.Entries) != 1 || got.Entries[0].Host != "after.test" {
		t.Fatalf("partial: %+v", got)
	}

	// One giant line with no newline at all.
	writeAudit(t, root, "oneline", strings.Repeat("y", sandboxEgressTailBytes*2))
	got = readTail(t, root, "oneline")
	if !got.Available || !got.Truncated || len(got.Entries) != 0 {
		t.Fatalf("oneline: %+v", got)
	}

	// Garbage, unknown decisions, oversized lines, an unterminated last line, blank lines.
	long := egressLine(strings.Repeat("h", sandboxEgressMaxLineBytes), "allow", 1)
	content := "not json\n" + "\n" + `{"decision":"maybe","host":"x"}` + "\n" + `[1,2,3]` + "\n" + `{"decision":"ALLOW","host":"case"}` + "\n" +
		long + egressLine("good.test", "allow", 7) + "\x00\xff\xfe\n" +
		strings.TrimSuffix(egressLine("unterminated.test", "deny", 0), "\n")
	writeAudit(t, root, "messy", content)
	got = readTail(t, root, "messy")
	if got.Allow != 1 || got.Deny != 0 || len(got.Entries) != 1 || got.Entries[0].Host != "good.test" || got.Truncated {
		t.Fatalf("messy: %+v", got)
	}

	// Long attacker-chosen fields are clipped on a rune boundary.
	host := strings.Repeat("é", 300)
	raw, _ := json.Marshal(map[string]any{"decision": "deny", "host": host, "protocol": strings.Repeat("p", 1000), "ts": "t", "port": 1})
	writeAudit(t, root, "clip", string(raw)+"\n")
	got = readTail(t, root, "clip")
	if len(got.Entries) != 1 {
		t.Fatalf("clip: %+v", got)
	}
	if h := got.Entries[0].Host; len(h) > sandboxEgressMaxField || len(h) < sandboxEgressMaxField-4 || !strings.HasPrefix(host, h) || strings.ContainsRune(h, '�') {
		t.Fatalf("clip: host len=%d", len(h))
	}
	if len(got.Entries[0].Protocol) != sandboxEgressMaxField {
		t.Fatalf("clip: protocol len=%d", len(got.Entries[0].Protocol))
	}

	// Empty file and missing file.
	writeAudit(t, root, "empty", "")
	if got = readTail(t, root, "empty"); !got.Available || len(got.Entries) != 0 || got.Truncated {
		t.Fatalf("empty: %+v", got)
	}
	if err := os.MkdirAll(filepath.Join(root, "nofile"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got = readTail(t, root, "nofile"); got.Available {
		t.Fatalf("nofile: %+v", got)
	}
	if got = readTail(t, root, "nodir"); got.Available {
		t.Fatalf("nodir: %+v", got)
	}
}

func TestSandboxOverviewCapsTaskCount(t *testing.T) {
	var tasks []sandbox.TaskStatus
	for i := range sandboxOverviewMaxTasks + 25 {
		tasks = append(tasks, sandbox.TaskStatus{TaskID: fmt.Sprintf("t%d", i)})
	}
	out, _ := getOverview(t, &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: healthyClient(tasks...)})
	if len(out.Tasks) != sandboxOverviewMaxTasks || !out.TasksTruncated {
		t.Fatalf("tasks = %d truncated = %v", len(out.Tasks), out.TasksTruncated)
	}
}

func TestSandboxErrorCode(t *testing.T) {
	for err, want := range map[error]string{
		nil:                          "",
		sandbox.ErrUnauthorized:      "unauthorized",
		sandbox.ErrDockerUnavailable: "backend_unavailable",
		sandbox.ErrNotFound:          "unsupported",
		sandbox.ErrRunnerUnavailable: "unreachable",
		context.DeadlineExceeded:     "timeout",
		errors.New("anything else"):  "unreachable",
	} {
		if got := sandboxErrorCode(err); got != want {
			t.Fatalf("sandboxErrorCode(%v) = %q, want %q", err, got, want)
		}
	}
}

// The real runner client must satisfy the optional capability the handler uses.
var _ sandboxTasksLister = (*sandbox.Client)(nil)

// TestSandboxOverviewEndToEndWithRunner drives the handler through the real
// sandbox.Client against a real RunnerServer.
func TestSandboxOverviewEndToEndWithRunner(t *testing.T) {
	root := t.TempDir()
	writeAudit(t, root, "55", egressLine("example.com", "deny", 0))
	rs, err := sandbox.NewRunnerServer("tok", "v9", &overviewBackend{})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: sandbox.NewClient(srv.URL, "tok"), auditRoot: root}
	out, _ := getOverview(t, s)
	if !out.Runner.OK || out.Runner.Version != "v9" || out.Backend != "fake" || !out.StatusSupported || len(out.Tasks) != 1 {
		t.Fatalf("overview = %+v", out)
	}
	if task := out.Tasks[0]; task.TaskID != "55" || task.Egress.Deny != 1 || task.Worker.Name != "w55" {
		t.Fatalf("task = %+v", task)
	}

	// Wrong token: the panel reports it without task data.
	s.sandboxClient = sandbox.NewClient(srv.URL, "wrong")
	out, _ = getOverview(t, s)
	if out.Runner.OK || out.Runner.Error != "unauthorized" || len(out.Tasks) != 0 {
		t.Fatalf("wrong token = %+v", out)
	}

	// Runner gone.
	s.sandboxClient = sandbox.NewClient(srv.URL, "tok")
	srv.Close()
	out, _ = getOverview(t, s)
	if out.Runner.OK || out.Runner.Error != "unreachable" || len(out.Tasks) != 0 {
		t.Fatalf("runner gone = %+v", out)
	}
}

type overviewBackend struct{}

func (overviewBackend) Ping(context.Context) error           { return nil }
func (overviewBackend) Recover(context.Context) (int, error) { return 0, nil }
func (overviewBackend) WorkerCount() int                     { return 1 }
func (overviewBackend) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}
func (overviewBackend) Kill(context.Context, string) error   { return nil }
func (overviewBackend) Delete(context.Context, string) error { return nil }
func (overviewBackend) Status(context.Context) (sandbox.TasksResponse, error) {
	return sandbox.TasksResponse{Backend: "fake", Tasks: []sandbox.TaskStatus{{TaskID: "55", Worker: sandbox.ComponentStatus{Name: "w55", State: "Running", Ready: true}}}}, nil
}

func TestSandboxOverviewScaling(t *testing.T) {
	// A runner without scaling: the key is absent, not null.
	client := healthyClient(sandbox.TaskStatus{TaskID: "1"})
	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: client}
	out, raw := getOverview(t, s)
	if out.Scaling != nil || strings.Contains(raw, `"scaling"`) {
		t.Fatalf("scaling without runner support: %s", raw)
	}

	// Docker: present and unsupported.
	client.tasks.Scaling = &sandbox.ScalingStatus{}
	out, raw = getOverview(t, s)
	if out.Scaling == nil || out.Scaling.Supported || !strings.Contains(raw, `"events":[]`) || !strings.Contains(string(raw), `"samples_ms":[]`) {
		t.Fatalf("unsupported scaling = %s", raw)
	}

	client.tasks.Tasks = []sandbox.TaskStatus{
		{TaskID: "1", ScalingState: sandbox.ScaleStateActive, InFlight: 2, LastActivity: "2026-12-01T10:00:00Z"},
		{TaskID: "2", ScalingState: sandbox.ScaleStateActive, LastActivity: "2026-12-01T09:50:00Z", IdleExpiresAt: "2026-12-01T10:05:00Z"},
		{TaskID: "3", ScalingState: sandbox.ScaleStateZero},
	}
	client.tasks.Scaling = &sandbox.ScalingStatus{
		Supported: true, IdleTimeoutSeconds: 900, MaxActive: 10, QueueTimeoutSeconds: 120,
		Active: 2, Starting: 1, Queued: 3, ScaledToZero: 1,
		ColdStart: sandbox.ColdStartStats{Count: 2, LastMS: 9000, P50MS: 4000, P95MS: 9000, SamplesMS: []int64{4000, 9000}},
		Events: []sandbox.ScaleEvent{
			{Time: "2026-12-01T09:00:00Z", TaskID: "3", Kind: sandbox.ScaleKindUp, Reason: sandbox.ScaleReasonFirstExec, DurationMS: 4000},
			{Time: "2026-12-01T09:30:00Z", TaskID: "3", Kind: sandbox.ScaleKindDown, Reason: sandbox.ScaleReasonIdle},
			{Time: "2026-12-01T09:31:00Z", TaskID: "../etc", Kind: sandbox.ScaleKindDown, Reason: sandbox.ScaleReasonIdle},
			{Time: "2026-12-01T09:32:00Z", TaskID: "3", Kind: "explode", Reason: "x"},
			{Time: "2026-12-01T09:33:00Z", TaskID: "2", Kind: sandbox.ScaleKindUp, Reason: strings.Repeat("r", 1000), DurationMS: 9000, QueueMS: 1500},
			{Time: "2026-12-01T09:34:00Z", TaskID: " 3", Kind: sandbox.ScaleKindDown, Reason: sandbox.ScaleReasonIdle},
			{Time: "2026-12-01T09:35:00Z", TaskID: "4", Kind: sandbox.ScaleKindUpFailed, Reason: sandbox.ScaleReasonFirstExec, DurationMS: 700, Error: strings.Repeat("e", 1000)},
		},
		Totals:    sandbox.ScaleTotals{ScaleUps: 7, ScaleDowns: 5, ScaleUpFailures: 1, Since: "2026-11-01T00:00:00Z"},
		Persisted: true,
	}
	out, raw = getOverview(t, s)
	sc := out.Scaling
	if sc == nil || !sc.Supported || sc.IdleTimeoutSeconds != 900 || sc.MaxActive != 10 || sc.QueueTimeoutSeconds != 120 ||
		sc.Active != 2 || sc.Starting != 1 || sc.Queued != 3 || sc.ScaledToZero != 1 {
		t.Fatalf("scaling = %+v", sc)
	}
	if sc.ColdStart.Count != 2 || sc.ColdStart.P50MS != 4000 || sc.ColdStart.P95MS != 9000 || len(sc.ColdStart.SamplesMS) != 2 {
		t.Fatalf("cold start = %+v", sc.ColdStart)
	}
	if len(sc.Events) != 4 || sc.Events[0].DurationMS != 4000 || sc.Events[1].Reason != sandbox.ScaleReasonIdle ||
		sc.Events[2].QueueMS != 1500 || len(sc.Events[2].Reason) != sandboxEgressMaxField {
		t.Fatalf("events = %+v", sc.Events)
	}
	// Failed scale-ups are relayed with a bounded error; totals and persisted too.
	if f := sc.Events[3]; f.Kind != sandbox.ScaleKindUpFailed || f.TaskID != "4" || len(f.Error) != sandboxEgressMaxField {
		t.Fatalf("failed event = %+v", f)
	}
	if !sc.Persisted || sc.Totals.ScaleUps != 7 || sc.Totals.ScaleUpFailures != 1 || sc.Totals.Since != "2026-11-01T00:00:00Z" {
		t.Fatalf("totals = %+v persisted=%v", sc.Totals, sc.Persisted)
	}
	if strings.Contains(raw, "../etc") || strings.Contains(string(raw), "explode") {
		t.Fatalf("unvalidated event relayed: %s", raw)
	}
	// Per-task scaling fields travel with the task.
	var doc struct {
		Tasks []map[string]any `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	if tk := doc.Tasks[0]; tk["scaling_state"] != "active" || tk["in_flight"] != 2.0 || tk["last_activity"] != "2026-12-01T10:00:00Z" {
		t.Fatalf("task 1 = %v", tk)
	}
	if tk := doc.Tasks[1]; tk["idle_expires_at"] != "2026-12-01T10:05:00Z" {
		t.Fatalf("task 2 = %v", tk)
	}
	if tk := doc.Tasks[2]; tk["scaling_state"] != "scaled_to_zero" {
		t.Fatalf("task 3 = %v", tk)
	}

	// Oversized history is cut to the newest entries; the runner's copy is untouched.
	big := &sandbox.ScalingStatus{Supported: true}
	for i := range 3 * sandboxScaleMaxEvents {
		big.Events = append(big.Events, sandbox.ScaleEvent{TaskID: "1", Kind: sandbox.ScaleKindUp, Reason: "resume", DurationMS: int64(i)})
		big.ColdStart.SamplesMS = append(big.ColdStart.SamplesMS, int64(i))
	}
	client.tasks.Scaling = big
	out, _ = getOverview(t, s)
	last := int64(3*sandboxScaleMaxEvents - 1)
	if n := len(out.Scaling.Events); n != sandboxScaleMaxEvents || out.Scaling.Events[n-1].DurationMS != last {
		t.Fatalf("bounded events = %d", n)
	}
	if n := len(out.Scaling.ColdStart.SamplesMS); n != sandboxScaleMaxSamples || out.Scaling.ColdStart.SamplesMS[n-1] != last {
		t.Fatalf("bounded samples = %d", n)
	}
	if len(big.Events) != 3*sandboxScaleMaxEvents {
		t.Fatal("boundScaling modified its input")
	}
}
