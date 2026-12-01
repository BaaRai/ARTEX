package sandbox

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/accessaudit"
)

func TestTaskAuditSpoolIdentityRedactionAndRunnerAuthentication(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "task-a")
	spool, err := OpenAuditSpool(dir, "task-a", "config-a")
	if err != nil {
		t.Fatal(err)
	}
	spool.Record(accessaudit.Event{Identity: accessaudit.Identity{TaskID: "forged-b", RunID: "forged-run", Agent: "forged-agent"}, URL: "https://user:pass@example.com/visible?secret=hidden", Method: "GET", Outcome: "response_headers", Status: 204, RequestID: "request-a"})
	spool.Close()
	backend := NewDockerBackend(DockerConfig{AuditRoot: base})
	runner, err := NewRunnerServer("fixture-token", "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(runner.Handler())
	defer srv.Close()
	for _, path := range []string{"/v1/access-audit/tasks", "/v1/tasks/task-a/access-audit"} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 {
			t.Fatal(res.Status)
		}
	}
	client := NewClient(srv.URL, "fixture-token")
	tasks, err := client.AuditTasks(t.Context(), "")
	if err != nil || len(tasks.Tasks) != 1 || tasks.Tasks[0] != "task-a" {
		t.Fatal(tasks, err)
	}
	page, err := client.ReadTaskAudit(t.Context(), "task-a", "")
	if err != nil || len(page.Records) != 1 {
		t.Fatal(page, err)
	}
	e := page.Records[0].Event
	if e.TaskID != "task-a" || e.RunID != "" || e.Agent != "" || e.URL != "https://example.com/visible" || e.Source != "docker_egress" {
		t.Fatal(e)
	}
	next, err := client.ReadTaskAudit(t.Context(), "task-a", page.Cursor)
	if err != nil || len(next.Records) != 0 || next.Cursor != page.Cursor {
		t.Fatal(next, err)
	}
	// The spool itself, not just API output, is redacted.
	files, _ := os.ReadDir(dir)
	for _, file := range files {
		raw, _ := os.ReadFile(filepath.Join(dir, file.Name()))
		for _, secret := range []string{"hidden", "user:pass", "forged-"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("secret in %s", file.Name())
			}
		}
	}
}

func TestTaskAuditCursorRotationPartialAndConfinedPaths(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "task-a")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("access-%020d-%s.jsonl", 1, strings.Repeat("a", 26))
	e := accessaudit.Event{Identity: accessaudit.Identity{TaskID: "other", RunID: "forged"}, ObservedAt: time.Now(), URL: "https://example.com/path?secret=hidden", Source: "native_http"}
	raw, _ := json.Marshal(e)
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	backend := NewDockerBackend(DockerConfig{AuditRoot: base})
	page, err := backend.ReadTaskAudit(t.Context(), "task-a", "")
	if err != nil || len(page.Records) != 0 {
		t.Fatal(page, err)
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	page, err = backend.ReadTaskAudit(t.Context(), "task-a", page.Cursor)
	if err != nil || len(page.Records) != 1 {
		t.Fatal(page, err)
	}
	if page.Records[0].Event.TaskID != "task-a" || page.Records[0].Event.RunID != "" {
		t.Fatal(page)
	}
	// Removing a consumed segment before the next poll must report a gap.
	nextName := fmt.Sprintf("access-%020d-%s.jsonl", 2, strings.Repeat("b", 26))
	if err := os.Rename(path, filepath.Join(dir, nextName)); err != nil {
		t.Fatal(err)
	}
	next, err := backend.ReadTaskAudit(t.Context(), "task-a", page.Cursor)
	if err != nil || !next.Gap {
		t.Fatal(next, err)
	}
	if _, err := backend.ReadTaskAudit(t.Context(), "task-a", `{"file":"../../host-secret","offset":0}`); err == nil {
		t.Fatal("traversal cursor accepted")
	}
	if err := os.Symlink(t.TempDir(), filepath.Join(base, "task-outside")); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadTaskAudit(t.Context(), "task-outside", ""); err == nil {
		t.Fatal("escaped task root")
	}
	if err := os.Symlink(dir, filepath.Join(base, "task-alias")); err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadTaskAudit(t.Context(), "task-alias", ""); err == nil {
		t.Fatal("cross-task alias accepted")
	}
}

func TestTaskAuditStartupRejectsStaleProxyProof(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "task-a")
	if _, err := OpenTaskAuditCA(dir); err != nil {
		t.Fatal(err)
	}
	spool, err := OpenAuditSpool(dir, "task-a", "old-config")
	if err != nil {
		t.Fatal(err)
	}
	spool.Close()
	backend := NewDockerBackend(DockerConfig{AuditRoot: base})
	if err := backend.waitTaskAudit(t.Context(), "task-a", "old-config"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Millisecond)
	defer cancel()
	if err := backend.waitTaskAudit(ctx, "task-a", "new-config"); err == nil {
		t.Fatal("old image accepted stale health")
	}
}

func TestTaskAuditRotationIsBoundedAndReportsLoss(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "task-a")
	spool, err := OpenAuditSpool(dir, "task-a", "config")
	if err != nil {
		t.Fatal(err)
	}
	backend := NewDockerBackend(DockerConfig{AuditRoot: base})
	first, err := backend.ReadTaskAudit(t.Context(), "task-a", "")
	if err != nil {
		t.Fatal(err)
	}
	// Feed the writer with backpressure to test disk rotation, not queue dropping.
	event := accessaudit.Event{ObservedAt: time.Now(), URL: "https://example.com/" + strings.Repeat("x", 4000), Outcome: "proxy_request"}
	for i := 0; i < 3300; i++ {
		spool.queue <- event
	}
	spool.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	names, err := auditSegments(root)
	if err != nil || len(names) != 2 {
		t.Fatal(names, err)
	}
	for _, name := range names {
		info, err := root.Stat(name)
		if err != nil || info.Size() > auditSegmentBytes {
			t.Fatal(info, err)
		}
	}
	page, err := backend.ReadTaskAudit(t.Context(), "task-a", first.Cursor)
	if err != nil || !page.Gap || len(page.Records) != 200 || !page.More {
		t.Fatalf("rotation loss must be visible: records=%d gap=%v more=%v err=%v", len(page.Records), page.Gap, page.More, err)
	}
	initial, err := backend.ReadTaskAudit(t.Context(), "task-a", "")
	if err != nil || !initial.Gap {
		t.Fatal("pre-collection rotation was hidden", err)
	}
}

func TestPanelEnvCannotOverrideDockerTrust(t *testing.T) {
	env := FilterPanelEnv([]string{"SSL_CERT_FILE=/panel/ca", "CURL_CA_BUNDLE=/panel/ca", "REQUESTS_CA_BUNDLE=/panel/ca", "GIT_SSL_CAINFO=/panel/ca", "NODE_EXTRA_CA_CERTS=/panel/ca", "HTTPS_PROXY=http://panel", "LANG=C"})
	if len(env) != 1 || env["LANG"] != "C" {
		t.Fatal(env)
	}
}

func TestTaskAuditFailedInitializationCannotUseFastReuse(t *testing.T) {
	// Simulate an old or broken proxy image that starts but produces no proof.
	var creates atomic.Int32
	docker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "task-a"}})
		case r.Method == "POST" && r.URL.Path == "/containers/create":
			creates.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "unready-proxy"})
		default:
			w.WriteHeader(204)
		}
	}))
	defer docker.Close()
	backend := NewDockerBackend(DockerConfig{WorkspaceRoot: t.TempDir(), AuditRoot: t.TempDir()})
	backend.http = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", docker.Listener.Addr().String())
	}}}
	backend.tasks["task-a"] = &taskContainers{taskID: "task-a", workerID: "existing-worker", workerAudit: true, auditConfigID: "old-config", scopeHash: scopeFingerprint(nil, nil)}
	for attempt := 0; attempt < 2; attempt++ {
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
		_, err := backend.ensureTask(ctx, "task-a", nil, nil)
		cancel()
		if err == nil {
			t.Fatal("unready proxy reused after failed initialization")
		}
		if backend.tasks["task-a"].auditConfigID != "" || backend.tasks["task-a"].proxyID != "" {
			t.Fatal("unready state lost or marked trusted")
		}
	}
	if creates.Load() != 2 {
		t.Fatal("second attempt bypassed initialization", creates.Load())
	}
	if err := backend.Delete(t.Context(), "task-a"); err != nil {
		t.Fatal("partial initialization cannot be cleaned up", err)
	}
}
