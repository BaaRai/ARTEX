package sandbox

// PR4 tests: with the PEP active, the worker is wired into Plane 2 (scoped
// DNS, resolv.conf pinned exclusively to the PEP) and Plane 3 (scoped SOCKS5
// via ALL_PROXY), HTTP/HTTPS stay on artex-egress-<task>:3128 (capture ->
// PEP), PEP-private state is never mounted into the worker or the egress
// proxy, and teardown removes artex-pep-<task> cleanly.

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
	"sync"
	"testing"
	"time"
)

// pepLifecycleFixture is the fake-Docker harness shared by the PR4 tests: it
// records every create and delete with the full spec, answers the PEP's
// healthcheck as healthy, and runs a complete Exec round-trip.
type pepLifecycleFixture struct {
	b         *DockerBackend
	root      string
	transport *http.Transport

	mu          sync.Mutex
	creates     map[string][]map[string]any
	createOrder []string
	deletes     []string
	pepHealthy  bool
	nextID      map[string]int
}

func newPEPLifecycleFixture(t *testing.T, taskID string, pepEnabled bool) *pepLifecycleFixture {
	t.Helper()
	f := &pepLifecycleFixture{
		root:       t.TempDir(),
		creates:    map[string][]map[string]any{},
		pepHealthy: true,
		nextID:     map[string]int{},
	}
	cfg := DockerConfig{WorkspaceRoot: f.root, AuditRoot: f.root}
	if pepEnabled {
		cfg.PEPImage = "rhodawk-pep:local"
	}
	f.b = NewDockerBackend(cfg)

	labels := map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: taskID}
	taskNet := "artex-task-" + taskID

	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/networks/"+taskNet:
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Driver": "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": labels})
		case r.URL.Path == "/networks/egress-net":
			_, _ = w.Write([]byte("{}"))
		case r.URL.Path == "/networks":
			_, _ = w.Write([]byte(`[{"Name":"egress-net","Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.18.0.0/16"}]}}]`))
		case strings.HasSuffix(r.URL.Path, "/connect"):
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/containers/create":
			name := r.URL.Query().Get("name")
			var spec map[string]any
			_ = json.NewDecoder(r.Body).Decode(&spec)
			f.mu.Lock()
			component := "other"
			switch {
			case strings.HasPrefix(name, "artex-pep-"):
				component = "pep"
			case strings.HasPrefix(name, "artex-egress-"):
				component = "proxy"
			case strings.HasPrefix(name, "artex-worker-"):
				component = "worker"
			}
			f.creates[component] = append(f.creates[component], spec)
			f.createOrder = append(f.createOrder, component)
			f.nextID[component]++
			id := fmt.Sprintf("%s-%d", component, f.nextID[component])
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
		case strings.HasPrefix(r.URL.Path, "/exec/") && strings.HasSuffix(r.URL.Path, "/json"):
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		case strings.HasPrefix(r.URL.Path, "/exec/") && strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/exec"):
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case strings.HasSuffix(r.URL.Path, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case strings.HasSuffix(r.URL.Path, "/json") && r.Method == http.MethodGet:
			name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			var health string
			if strings.Contains(name, "pep") {
				f.mu.Lock()
				health = map[bool]string{true: "healthy", false: "starting"}[f.pepHealthy]
				f.mu.Unlock()
				_, _ = w.Write([]byte(fmt.Sprintf(`{"State":{"Status":"running","Health":{"Status":%q}},"NetworkSettings":{"Networks":{%q:{"IPAddress":"172.29.0.5"},"egress-net":{"IPAddress":"172.18.0.50"}}}}`, health, taskNet)))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`{"State":{"Status":"running"},"NetworkSettings":{"Networks":{%q:{"IPAddress":"172.29.0.9"},"egress-net":{"IPAddress":"172.18.0.9"}}}}`, taskNet)))
		case r.Method == http.MethodDelete:
			f.mu.Lock()
			f.deletes = append(f.deletes, strings.TrimPrefix(r.URL.Path, "/containers/"))
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)

	f.transport = f.b.http.Transport.(*http.Transport)
	f.transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(f.transport.CloseIdleConnections)
	return f
}

func (f *pepLifecycleFixture) exec(t *testing.T, ctx context.Context, taskID string) {
	t.Helper()
	if _, err := f.b.Exec(ctx, taskID, ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
}

func (f *pepLifecycleFixture) spec(t *testing.T, component string) map[string]any {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	specs := f.creates[component]
	if len(specs) == 0 {
		t.Fatalf("no %s container was created", component)
	}
	return specs[len(specs)-1]
}

func (f *pepLifecycleFixture) stringEnv(t *testing.T, spec map[string]any, key string) string {
	t.Helper()
	for _, kv := range pepStringEnv(spec) {
		if v, ok := strings.CutPrefix(kv, key+"="); ok {
			return v
		}
	}
	return ""
}

func (f *pepLifecycleFixture) binds(t *testing.T, spec map[string]any) []string {
	t.Helper()
	raw, ok := spec["HostConfig"].(map[string]any)["Binds"].([]any)
	if !ok {
		t.Fatalf("spec carries no Binds: %v", spec["HostConfig"])
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// TestPEPWorkerPlane2DNSPinsExclusivelyToThePEP: the worker's per-task
// resolv.conf names ONLY the PEP, and nothing else resolves.
func TestPEPWorkerPlane2DNSPinsExclusivelyToThePEP(t *testing.T) {
	f := newPEPLifecycleFixture(t, "42", true)
	f.exec(t, context.Background(), "42")

	// The bind points at /etc/resolv.conf, read-only.
	worker := f.spec(t, "worker")
	found := false
	for _, bind := range f.binds(t, worker) {
		if strings.HasSuffix(bind, ":/etc/resolv.conf:ro") {
			found = true
			hostPath := strings.TrimSuffix(strings.TrimSuffix(bind, ":/etc/resolv.conf:ro"), "/resolv.conf")
			if !strings.Contains(hostPath, filepath.Join("_resolver", "42")) {
				t.Fatalf("resolver bind %q is not the task's per-task file", bind)
			}
		}
	}
	if !found {
		t.Fatalf("worker has no /etc/resolv.conf bind: %v", f.binds(t, worker))
	}

	// The staged file names exactly one server: the PEP's task-network IP.
	resolverPath := filepath.Join(f.root, "_resolver", "42", "resolv.conf")
	raw, err := os.ReadFile(resolverPath)
	if err != nil {
		t.Fatalf("read staged resolver file: %v", err)
	}
	if string(raw) != "nameserver 172.29.0.5\noptions edns0\n" {
		t.Fatalf("worker resolv.conf = %q, want the PEP as the sole nameserver", raw)
	}

	// The writer refuses a bad task id (symlink-safe paths).
	if err := f.b.writeWorkerResolverFile("../escape", []string{"172.29.0.5"}); err == nil {
		t.Fatal("invalid task id accepted for the worker resolver file")
	}
}

// TestPEPWorkerEnvPlanes: HTTP/HTTPS stay on artex-egress-<task>:3128,
// ALL_PROXY points at the PEP's Plane 3, and the RHODAWK_* exports are set.
func TestPEPWorkerEnvPlanes(t *testing.T) {
	f := newPEPLifecycleFixture(t, "42", true)
	f.exec(t, context.Background(), "42")

	worker := f.spec(t, "worker")
	env := func(k string) string { return f.stringEnv(t, worker, k) }
	// Capture path unchanged: the egress proxy by name on :3128.
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
		if got := env(k); got != "http://artex-egress-42:3128" {
			t.Fatalf("%s = %q, want http://artex-egress-42:3128", k, got)
		}
	}
	// Plane 3: SOCKS5 hits the PEP directly, with IP pinning.
	for _, k := range []string{"ALL_PROXY", "all_proxy"} {
		if got := env(k); got != "socks5h://172.29.0.5:1080" {
			t.Fatalf("%s = %q, want socks5h://172.29.0.5:1080", k, got)
		}
	}
	if got := env("RHODAWK_PROXY_SOCKS5"); got != "socks5h://172.29.0.5:1080" {
		t.Fatalf("RHODAWK_PROXY_SOCKS5 = %q", got)
	}
	if got := env("RHODAWK_PROXY_DNS"); got != "172.29.0.5:53" {
		t.Fatalf("RHODAWK_PROXY_DNS = %q", got)
	}
	// The egress proxy's name must stay resolvable with the PEP-only DNS.
	hostCfg := worker["HostConfig"].(map[string]any)
	extra, _ := json.Marshal(hostCfg["ExtraHosts"])
	if !strings.Contains(string(extra), "artex-egress-42:172.29.0.9") {
		t.Fatalf("worker ExtraHosts %s does not pin the egress proxy", extra)
	}
}

// TestPEPWorkerMountsNeverExposePEPPrivateState: ca-priv and the PEP audit
// ledger are mounted into the PEP container only; the public CA dir reaches
// the egress proxy read-only; the worker sees none of them.
func TestPEPWorkerMountsNeverExposePEPPrivateState(t *testing.T) {
	f := newPEPLifecycleFixture(t, "42", true)
	f.exec(t, context.Background(), "42")

	for _, component := range []string{"worker", "proxy"} {
		for _, bind := range f.binds(t, f.spec(t, component)) {
			if strings.Contains(bind, "ca-priv") {
				t.Fatalf("%s bind exposes the PEP private CA dir: %q", component, bind)
			}
			if strings.Contains(bind, "/_pep/42/audit") {
				t.Fatalf("%s bind exposes the PEP audit ledger dir: %q", component, bind)
			}
		}
	}
	// The PEP itself mounts all four, manifest read-only.
	pep := f.spec(t, "pep")
	pepBinds := strings.Join(f.binds(t, pep), "\n")
	for _, want := range []string{
		":/etc/rhodawk/compiled_scope.json:ro",
		":/etc/rhodawk/ca-priv:rw",
		":/etc/rhodawk/ca-pub:rw",
		":/var/log/rhodawk-proxy:rw",
	} {
		if !strings.Contains(pepBinds, want) {
			t.Fatalf("pep binds missing %q:\n%s", want, pepBinds)
		}
	}
	// And the proxy still gets exactly the public CA, read-only.
	proxy := f.spec(t, "proxy")
	proxyBinds := strings.Join(f.binds(t, proxy), "\n")
	if !strings.Contains(proxyBinds, ":/etc/rhodawk/ca-pub:ro") {
		t.Fatalf("proxy binds missing the public CA mount:\n%s", proxyBinds)
	}
}

// TestPEPTeardownRemovesPEPContainer: Delete removes artex-pep-<task>
// alongside the worker and the egress proxy, and a deleted task refuses
// further execs.
func TestPEPTeardownRemovesPEPContainer(t *testing.T) {
	f := newPEPLifecycleFixture(t, "42", true)
	ctx := context.Background()
	f.exec(t, ctx, "42")

	if err := f.b.Delete(ctx, "42"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	f.mu.Lock()
	deleted := append([]string(nil), f.deletes...)
	f.mu.Unlock()
	sawPep, sawProxy, sawWorker := false, false, false
	for _, d := range deleted {
		sawPep = sawPep || strings.HasPrefix(d, "pep-")
		sawProxy = sawProxy || strings.HasPrefix(d, "proxy-")
		sawWorker = sawWorker || strings.HasPrefix(d, "worker-")
	}
	if !sawPep || !sawProxy || !sawWorker {
		t.Fatalf("teardown missing containers: pep=%t proxy=%t worker=%t (deleted: %v)", sawPep, sawProxy, sawWorker, deleted)
	}
	// The task is forgotten by the backend (a later exec would re-provision
	// a fresh sandbox, as upstream Delete semantics guarantee).
	found := false
	for _, id := range f.b.TaskIDs() {
		found = found || id == "42"
	}
	if found {
		t.Fatal("task 42 still tracked after Delete")
	}
	// The PEP's private CA key is cleaned from the host; the manifest and
	// ledger stay for the evidence trail.
	if _, err := os.Stat(filepath.Join(f.root, "_pep", "42", "ca-priv")); !os.IsNotExist(err) {
		t.Fatal("the PEP private CA dir survived teardown")
	}
	if _, err := os.Stat(filepath.Join(f.root, "_pep", "42", PEPManifestFile)); err != nil {
		t.Fatal("the staged manifest was lost on teardown (evidence trail)")
	}
}

// TestPEPUnhealthyPEPFailsClosed: a PEP that never becomes healthy blocks the
// exec instead of starting a worker without enforcement.
func TestPEPUnhealthyPEPFailsClosed(t *testing.T) {
	f := newPEPLifecycleFixture(t, "43", true)
	f.mu.Lock()
	f.pepHealthy = false
	f.mu.Unlock()
	// Shrink the health timeout so the test stays fast.
	defer func(v int64) { PEPTLSHealthTimeout = time.Duration(v) }(int64(PEPTLSHealthTimeout))
	PEPTLSHealthTimeout = 2 * time.Second

	_, err := f.b.Exec(context.Background(), "43", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000, ScopeDomains: []string{"xxx.com"}})
	if err == nil {
		t.Fatal("Exec succeeded although the PEP never became healthy")
	}
	if !strings.Contains(err.Error(), "not healthy") && !strings.Contains(err.Error(), "exited") {
		t.Fatalf("unhealthy PEP error should name the healthcheck: %v", err)
	}
	// No worker was created: the failure is before the worker, as designed.
	f.mu.Lock()
	workers := len(f.creates["worker"])
	f.mu.Unlock()
	if workers != 0 {
		t.Fatalf("worker created despite the unhealthy PEP (%d creates)", workers)
	}
}
