package sandbox

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// createRecorder is a Docker stub that answers the calls ensureTask makes and
// keeps the JSON body of every /containers/create, keyed by container name, so a
// test can assert the container spec the runner sends.
type createRecorder struct {
	mu      sync.Mutex
	creates map[string]map[string]any
	nextID  int
	// createCount counts create calls (map keys repeat for the same name, so len
	// never grows on a recreate).
	createCount int
	// failStart makes POST /containers/{id}/start fail, so a test can force the
	// "container is gone" path.
	failStart bool
	// egressNet/captureNet are the configured network names, reported by the
	// GET /networks handler so the proxy's never-list finds their subnets.
	egressNet, captureNet string
}

func newCreateRecorder() *createRecorder {
	return &createRecorder{creates: map[string]map[string]any{}, egressNet: "egress-net", captureNet: "capture-net"}
}

func (f *createRecorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	method := r.Method
	switch {
	case method == http.MethodGet && p == "/networks":
		// ensureTask asks for the network subnets to build the proxy's
		// never-list; the egress and capture networks it manages are reported
		// with fixed, internal subnets.
		_ = json.NewEncoder(w).Encode([]map[string]any{
			{"Name": f.egressNet, "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}}}},
			{"Name": f.captureNet, "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.31.7.0/24", "Gateway": "172.31.7.1"}}}},
		})
	case method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
		// First inspect of a network 404s (so it gets created); the created one
		// is then internal=true with the runner labels, as ensureNetwork re-reads.
		name := strings.TrimPrefix(p, "/networks/")
		labels := map[string]string{LabelManagedBy: ManagedByRunner}
		if strings.HasPrefix(name, "artex-task-") {
			labels[LabelTask] = strings.TrimPrefix(name, "artex-task-")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"Internal": true, "Labels": labels})
	case method == http.MethodPost && p == "/networks/create":
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"Id":"net-1"}`))
	case method == http.MethodPost && strings.HasSuffix(p, "/connect"):
		w.WriteHeader(http.StatusOK)
	case method == http.MethodPost && p == "/containers/create":
		name := r.URL.Query().Get("name")
		var spec map[string]any
		if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
			http.Error(w, "bad spec", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.nextID++
		f.createCount++
		id := fmt.Sprintf("cid-%d", f.nextID)
		f.creates[name] = spec
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
	case method == http.MethodPost && strings.HasSuffix(p, "/start"):
		if f.failStart {
			http.Error(w, "no such container", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusOK)
	}
}

func (f *createRecorder) spec(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates[name]
}

func (f *createRecorder) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.createCount
}

func newCreateRecorderBackend(t *testing.T, f *createRecorder, mods ...func(*DockerConfig)) *DockerBackend {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	ws, au := t.TempDir(), t.TempDir()
	cfg := DockerConfig{
		SocketPath:        sock,
		WorkerImage:       "artex-worker:test",
		ProxyImage:        "artex-proxy:test",
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
		TaskNetPrefix:     "artex-task-",
		EgressNet:         "artex-egress-net",
	}
	for _, m := range mods {
		m(&cfg)
	}
	f.egressNet, f.captureNet = cfg.EgressNet, cfg.CaptureNet
	return NewDockerBackend(cfg)
}

// dockerEnvOf returns the value of name in a Docker "Env" list of KEY=VALUE strings.
func dockerEnvOf(spec map[string]any, name string) string {
	env, _ := spec["Env"].([]any)
	for _, e := range env {
		s, _ := e.(string)
		if k, v, ok := strings.Cut(s, "="); ok && k == name {
			return v
		}
	}
	return ""
}

// The egress proxy container gets the upstream as ARTEX_UPSTREAM_PROXY. It must
// never get HTTP_PROXY/HTTPS_PROXY: those would make the proxy dial itself.
func TestDockerProxyContainerSpecCarriesUpstream(t *testing.T) {
	rec := newCreateRecorder()
	b := newCreateRecorderBackend(t, rec, func(c *DockerConfig) {
		c.EgressHostAlias = "artex-host-gateway:host-gateway"
	})

	upstream := "socks5://artex-host-gateway:9050"
	if _, err := b.ensureTask(t.Context(), "up1", []string{"allowed.example"}, nil, nil, upstream); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	spec := rec.spec("artex-egress-up1")
	if spec == nil {
		t.Fatalf("proxy container was not created; created: %v", rec.creates)
	}
	if got := dockerEnvOf(spec, "ARTEX_UPSTREAM_PROXY"); got != upstream {
		t.Fatalf("ARTEX_UPSTREAM_PROXY = %q, want %q", got, upstream)
	}
	for _, n := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if got := dockerEnvOf(spec, n); got != "" {
			t.Fatalf("proxy container must not get its own %s: %q", n, got)
		}
	}
	// The task scope is still what the proxy enforces, upstream or not.
	if got := dockerEnvOf(spec, "ARTEX_SCOPE_DOMAINS"); got != "allowed.example" {
		t.Fatalf("ARTEX_SCOPE_DOMAINS = %q", got)
	}
	hc, _ := spec["HostConfig"].(map[string]any)
	hosts, _ := hc["ExtraHosts"].([]any)
	if len(hosts) != 1 || hosts[0] != "artex-host-gateway:host-gateway" {
		t.Fatalf("ExtraHosts = %v, want the host gateway alias", hc["ExtraHosts"])
	}
}

// Without an upstream configured, the proxy container must carry no
// ARTEX_UPSTREAM_PROXY at all (rather than an empty one) and no host alias: the
// alias is only useful to reach an upstream, and adding it unconditionally would
// change the container spec for deployments that never use one.
func TestDockerProxyContainerOmitsUpstreamWhenUnset(t *testing.T) {
	rec := newCreateRecorder()
	b := newCreateRecorderBackend(t, rec, func(c *DockerConfig) {
		c.EgressHostAlias = "artex-host-gateway:host-gateway"
	})

	if _, err := b.ensureTask(t.Context(), "up0", []string{"allowed.example"}, nil, nil, ""); err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	spec := rec.spec("artex-egress-up0")
	if spec == nil {
		t.Fatal("proxy container was not created")
	}
	if env, _ := spec["Env"].([]any); len(env) > 0 {
		for _, e := range env {
			if s, _ := e.(string); strings.HasPrefix(s, "ARTEX_UPSTREAM_PROXY=") {
				t.Fatalf("unexpected upstream env: %q", s)
			}
		}
	}
	hc, _ := spec["HostConfig"].(map[string]any)
	if hc["ExtraHosts"] != nil {
		t.Fatalf("ExtraHosts = %v, want none without an upstream", hc["ExtraHosts"])
	}
}

// A changed upstream must replace the proxy container: the value is baked in as
// env, so reusing the old container would keep dialing the old exit. An
// unchanged one must be reused rather than recreated on every exec.
func TestDockerUpstreamChangeRecreatesProxy(t *testing.T) {
	rec := newCreateRecorder()
	b := newCreateRecorderBackend(t, rec)
	ctx := t.Context()

	first, err := b.ensureTask(ctx, "up2", []string{"allowed.example"}, nil, nil, "")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if first.proxyURL != "" {
		t.Fatalf("proxyURL = %q, want empty", first.proxyURL)
	}
	firstID := first.proxyID
	firstCreates := rec.count()

	second, err := b.ensureTask(ctx, "up2", []string{"allowed.example"}, nil, nil, "socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	// ensureTask returns the live entry, so the first handle keeps updating;
	// compare against the ID captured above.
	if second.proxyID == firstID {
		t.Fatal("proxy container was reused after the upstream changed")
	}
	if second.proxyURL != "socks5://127.0.0.1:9050" {
		t.Fatalf("proxyURL = %q", second.proxyURL)
	}
	if got := dockerEnvOf(rec.spec("artex-egress-up2"), "ARTEX_UPSTREAM_PROXY"); got != "socks5://127.0.0.1:9050" {
		t.Fatalf("recreated proxy ARTEX_UPSTREAM_PROXY = %q", got)
	}
	// At least one new container: the proxy was rebuilt for the new exit, not
	// silently kept. (The worker is kept; only the proxy carries the upstream.)
	if got := rec.count(); got <= firstCreates {
		t.Fatalf("create calls = %d after the upstream changed, want > %d", got, firstCreates)
	}

	// Same upstream again: reuse, no churn per exec.
	before := rec.count()
	third, err := b.ensureTask(ctx, "up2", []string{"allowed.example"}, nil, nil, "socks5://127.0.0.1:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	secondID := second.proxyID
	if third.proxyID != secondID {
		t.Fatal("proxy container was recreated although nothing changed")
	}
	if got := rec.count(); got != before {
		t.Fatalf("create calls changed on an unchanged exec: %d -> %d", before, got)
	}
}

// Turning the host-gateway alias on or off changes the container spec, so it
// must replace the proxy container too.
func TestDockerHostAliasChangeRecreatesProxy(t *testing.T) {
	rec := newCreateRecorder()
	b := newCreateRecorderBackend(t, rec, func(c *DockerConfig) {
		c.EgressHostAlias = "artex-host-gateway:host-gateway"
	})
	ctx := t.Context()

	first, err := b.ensureTask(ctx, "up3", []string{"allowed.example"}, nil, nil, "socks5://artex-host-gateway:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if first.egressHostAlias != "artex-host-gateway:host-gateway" {
		t.Fatalf("egressHostAlias = %q", first.egressHostAlias)
	}
	firstID := first.proxyID

	b.cfg.EgressHostAlias = ""
	second, err := b.ensureTask(ctx, "up3", []string{"allowed.example"}, nil, nil, "socks5://artex-host-gateway:9050")
	if err != nil {
		t.Fatalf("ensureTask: %v", err)
	}
	if second.proxyID == firstID {
		t.Fatal("proxy container was reused after the host alias was removed")
	}
	if second.egressHostAlias != "" {
		t.Fatalf("egressHostAlias = %q, want empty", second.egressHostAlias)
	}
	hc, _ := rec.spec("artex-egress-up3")["HostConfig"].(map[string]any)
	if hc["ExtraHosts"] != nil {
		t.Fatalf("ExtraHosts = %v, want none", hc["ExtraHosts"])
	}
}
