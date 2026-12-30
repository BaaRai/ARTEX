package sandbox

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestMCPCaptureDoesNotReplaceRecoveredWorker(t *testing.T) {
	f := &captureMCPDocker{stream: mcpFrame(t, MCPResponse{Tools: []MCPTool{}})}
	extraHosts := []string{"host.docker.internal:host-gateway"}
	ws, au := t.TempDir(), t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: au, HostAuditRoot: au,
		CaptureUpstream: "artex:8788", TaskExtraHosts: extraHosts,
	})
	b.http.Transport = mcpTestTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		if r.Method == http.MethodGet && r.URL.Path == "/containers/old-worker/json" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"HostConfig": map[string]any{"ExtraHosts": extraHosts},
			})
		} else {
			f.ServeHTTP(w, r)
		}
		return w.Result(), nil
	})
	b.cfg.MCPProfiles = map[string]MCPProfile{
		"fixture": {Image: "test:local", Command: "/usr/bin/fixture", MemoryMiB: 512},
	}
	tc := seedTask(b, "t1", "old-worker", "", "artex-task-t1")
	tc.workerRecovered = true
	tc.workerModeKnown = true
	tc.workerLandlock = b.LandlockMode()
	tc.workerCapture = false
	tc.workerExtraHosts = extraHostsFingerprint(extraHosts)
	ca, _ := testCert(t, true)
	req := MCPRequest{Server: "fixture", Method: "list", TimeoutMS: 5000}
	req.SetCaptureState(&ExecCapture{CACertPEM: ca, Token: "capture-token"})

	if _, err := b.MCP(context.Background(), "t1", req); err != nil {
		t.Fatal(err)
	}
	proxies, workers, removed := f.snapshot()
	if slices.Contains(removed, "old-worker") || tc.workerID != "old-worker" || tc.workerRecovered || len(workers) != 0 {
		t.Fatalf("capture MCP changed recovered worker: removed=%v workerID=%q recovered=%v workers=%+v", removed, tc.workerID, tc.workerRecovered, workers)
	}
	if len(proxies) != 1 || !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") {
		t.Fatalf("MCP proxy env = %v, want the capture chain", proxies)
	}

	if _, err := b.ensureTaskCapture(context.Background(), "t1", nil, nil, nil, &captureRequest{on: true, token: "capture-token", caPEM: ca}); err != nil {
		t.Fatal(err)
	}
	_, workers, removed = f.snapshot()
	if !slices.Contains(removed, "old-worker") || len(workers) != 1 || workers[0].Labels[labelCaptureCA] != "1" {
		t.Fatalf("capture Exec setup: removed=%v workers=%+v, want the old worker replaced with a capture worker", removed, workers)
	}
}

const captureMCPContainerID = "acacacacacacacacacacacacacacacacacacacacacacacacacacacacacacacac"

type captureMCPDocker struct {
	captureDocker
	mu            sync.Mutex
	bridgePayload []byte
	labels        map[string]string
	limit         int64
	stream        []byte
}

func (f *captureMCPDocker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case r.Method == http.MethodPost && p == "/containers/create" && strings.HasPrefix(r.URL.Query().Get("name"), "artex-mcp-"):
		var spec struct {
			Labels     map[string]string
			HostConfig struct{ Memory int64 }
		}
		if json.NewDecoder(r.Body).Decode(&spec) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.labels, f.limit = spec.Labels, spec.HostConfig.Memory
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": captureMCPContainerID})
	case r.Method == http.MethodGet && p == "/containers/"+captureMCPContainerID+"/json":
		f.mu.Lock()
		defer f.mu.Unlock()
		writeMCPInspect(w, captureMCPContainerID, f.labels, f.limit)
	case r.Method == http.MethodPost && p == "/containers/"+captureMCPContainerID+"/exec":
		var spec struct {
			Cmd []string
		}
		if json.NewDecoder(r.Body).Decode(&spec) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		call := slices.Index(spec.Cmd, "--call")
		if call < 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		raw, err := base64.RawURLEncoding.DecodeString(strings.Join(spec.Cmd[call+1:], ""))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.bridgePayload = raw
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
	case r.Method == http.MethodPost && p == "/exec/exec-1/start":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(f.stream)
	case r.Method == http.MethodGet && p == "/exec/exec-1/json":
		_ = json.NewEncoder(w).Encode(map[string]any{"ExitCode": 0, "Running": false})
	default:
		f.captureDocker.ServeHTTP(w, r)
	}
}

func (f *captureMCPDocker) payload() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.bridgePayload)
}

func TestMCPRouteCaptureStartsChainedProxyAndStripsBridgeState(t *testing.T) {
	f := &captureMCPDocker{stream: mcpFrame(t, MCPResponse{Tools: []MCPTool{}})}
	ws, au := t.TempDir(), t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: au, HostAuditRoot: au,
		CaptureUpstream: "artex:8788",
		MCPProfiles: map[string]MCPProfile{
			"fixture": {Image: "test:local", Command: "/usr/bin/fixture", MemoryMiB: 512},
		},
	})
	b.http.Transport = mcpTestTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		return w.Result(), nil
	})
	rs, err := NewRunnerServer("token", "test", b)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := testCert(t, true)
	body, _ := json.Marshal(map[string]any{
		"server": "fixture", "method": "list", "timeout_ms": 5000,
		"scope_domains": []string{"example.com"},
		"capture":       map[string]string{"ca_cert_pem": ca, "token": "capture-token"},
	})
	r := httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer token")
	w := httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("capture MCP request: HTTP %d %s", w.Code, w.Body.String())
	}

	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 || !slices.Contains(proxies[0], EnvCaptureUpstream+"=artex:8788") ||
		!slices.Contains(proxies[0], EnvCaptureToken+"=capture-token") {
		t.Fatalf("first MCP proxy env = %v, want the capture chain", proxies)
	}
	wantProxies := proxies
	raw := f.payload()
	if len(raw) == 0 {
		t.Fatal("MCP bridge received no request")
	}
	var forwarded map[string]any
	if err := json.Unmarshal(raw, &forwarded); err != nil {
		t.Fatal(err)
	}
	if _, ok := forwarded["capture"]; ok || strings.Contains(string(raw), "capture-token") {
		t.Fatalf("capture state reached the MCP bridge: %s", raw)
	}

	body, _ = json.Marshal(map[string]any{
		"server": "fixture", "method": "list", "timeout_ms": 5000,
		"scope_domains": []string{"example.com"},
	})
	r = httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer token")
	w = httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("MCP request without capture: HTTP %d %s", w.Code, w.Body.String())
	}
	proxies, _, _ = f.snapshot()
	if !reflect.DeepEqual(proxies, wantProxies) || !hasEnv(proxies[len(proxies)-1], EnvCaptureUpstream) ||
		!hasEnv(proxies[len(proxies)-1], EnvCaptureToken) {
		t.Fatalf("MCP proxy env = %v, want the unchanged capture chain", proxies)
	}

	body, _ = json.Marshal(map[string]any{
		"server": "fixture", "method": "list", "timeout_ms": 5000,
		"scope_domains": []string{"example.com"},
		"CaPtUrE":       nil,
	})
	r = httptest.NewRequest(http.MethodPost, "/v1/tasks/t1/mcp", strings.NewReader(string(body)))
	r.Header.Set("Authorization", "Bearer token")
	w = httptest.NewRecorder()
	rs.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("capture-off MCP request: HTTP %d %s", w.Code, w.Body.String())
	}
	proxies, _, _ = f.snapshot()
	if len(proxies) != 2 || hasEnv(proxies[1], EnvCaptureUpstream) || hasEnv(proxies[1], EnvCaptureToken) {
		t.Fatalf("capture off: proxy env = %v, want a new unchained proxy", proxies)
	}
}

func TestMCPCaptureDoesNotWriteCAWhileTaskLifecycleIsLocked(t *testing.T) {
	ws, au := t.TempDir(), t.TempDir()
	b := NewDockerBackend(DockerConfig{
		WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: au, HostAuditRoot: au,
		CaptureUpstream: "artex:8788",
		MCPProfiles: map[string]MCPProfile{
			"fixture": {Image: "test:local", Command: "/usr/bin/fixture", MemoryMiB: 512},
		},
	})
	tc := &taskContainers{taskID: "t1"}
	b.tasks["t1"] = tc
	epoch := tc.mcpEpoch
	tc.cleanupMu.Lock()

	ca, _ := testCert(t, true)
	done := make(chan error, 1)
	go func() {
		_, err := b.ensureTaskStateCaptureAdmitted(context.Background(), tc, nil, nil, nil, &epoch,
			&captureRequest{on: true, token: "capture-token", caPEM: ca, preserveWorker: true},
			WorkerMemoryProfileStandard, nil)
		done <- err
	}()

	caPath := filepath.Join(b.localCaptureDir("t1"), captureCAFile)
	if _, err := os.Stat(caPath); err == nil {
		tc.cleanupMu.Unlock()
		<-done
		t.Fatal("capture CA was written before the task lifecycle check")
	}
	b.mu.Lock()
	delete(b.tasks, "t1")
	b.mu.Unlock()
	tc.cleanupMu.Unlock()
	if err := <-done; !errors.Is(err, ErrNotFound) {
		t.Fatalf("MCP error = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(caPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("capture CA after stale request = %v, want absent", err)
	}
}

func TestMCPPlaywrightCapturePinsCA(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "artex:8788")
	profile := MCPProfile{
		Image: "playwright:test", Command: "/usr/local/bin/playwright-mcp",
		Args: []string{"--headless", "--browser", "chromium"}, MemoryMiB: 256,
	}
	b.cfg.MCPProfiles = map[string]MCPProfile{"browser": profile}
	ca, _ := testCert(t, true)
	if err := b.writeCaptureCA("t1", ca); err != nil {
		t.Fatal(err)
	}
	tc := seedTask(b, "t1", "worker-1", "proxy-1", "artex-task-t1")
	tc.capture = true
	m := &mcpContainer{}
	tc.mcps = map[string]*mcpContainer{"browser": m}
	if _, err := b.ensureMCP(context.Background(), tc, "browser", m, profile, tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	browserID := m.id
	proxies, _, _ := f.snapshot()
	var mcpEnv []string
	for _, env := range proxies {
		if envValue(env, "PLAYWRIGHT_MCP_CONFIG") != "" {
			mcpEnv = env
		}
	}
	if mcpEnv == nil {
		t.Fatalf("no Playwright MCP container env: %v", proxies)
	}
	if got := envValue(mcpEnv, "PLAYWRIGHT_MCP_CONFIG"); got != WorkerCaptureDir+"/"+capturePlaywrightConfigFile {
		t.Fatalf("PLAYWRIGHT_MCP_CONFIG = %q", got)
	}
	if got := envValue(mcpEnv, "NODE_EXTRA_CA_CERTS"); got != WorkerCaptureDir+"/"+captureCAFile {
		t.Fatalf("NODE_EXTRA_CA_CERTS = %q", got)
	}
	raw, err := os.ReadFile(filepath.Join(b.localCaptureDir("t1"), capturePlaywrightConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	spki, err := captureCASPki([]byte(ca))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Browser struct {
			LaunchOptions struct {
				Args []string `json:"args"`
			} `json:"launchOptions"`
		} `json:"browser"`
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Browser.LaunchOptions.Args) != 1 ||
		cfg.Browser.LaunchOptions.Args[0] != "--ignore-certificate-errors-spki-list="+spki {
		t.Fatalf("launch args = %v, want SPKI pin %s", cfg.Browser.LaunchOptions.Args, spki)
	}
	if strings.Contains(string(raw), `"--ignore-certificate-errors"`) {
		t.Fatalf("Playwright config disables TLS verification globally: %s", raw)
	}

	// A non-Playwright MCP profile gets the CA env but no Playwright config.
	other := MCPProfile{Image: "tools:test", Command: "/usr/bin/python3", MemoryMiB: 256}
	b.cfg.MCPProfiles["other"] = other
	om := &mcpContainer{}
	tc.mcps["other"] = om
	if _, err := b.ensureMCP(context.Background(), tc, "other", om, other, tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ = f.snapshot()
	var otherEnv []string
	for _, env := range proxies {
		if envValue(env, "NODE_EXTRA_CA_CERTS") != "" && envValue(env, "PLAYWRIGHT_MCP_CONFIG") == "" {
			otherEnv = env
		}
	}
	if otherEnv == nil {
		t.Fatalf("non-Playwright MCP env = %v, want CA env without Playwright config", proxies)
	}

	// A new capture CA changes the Playwright config fingerprint and replaces
	// the MCP container so Chromium picks up the new pin.
	ca2, _ := testCert(t, true)
	if err := b.writeCaptureCA("t1", ca2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.ensureMCP(context.Background(), tc, "browser", m, profile, tc.admissionSnapshot()); err != nil {
		t.Fatal(err)
	}
	_, _, removed := f.snapshot()
	foundRemoved := false
	for _, id := range removed {
		if id == browserID {
			foundRemoved = true
		}
	}
	if !foundRemoved {
		t.Fatalf("MCP container was not replaced after CA change (removed=%v)", removed)
	}
	raw, err = os.ReadFile(filepath.Join(b.localCaptureDir("t1"), capturePlaywrightConfigFile))
	if err != nil {
		t.Fatal(err)
	}
	spki2, err := captureCASPki([]byte(ca2))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "--ignore-certificate-errors-spki-list="+spki2) {
		t.Fatalf("Playwright config did not update to new SPKI %s: %s", spki2, raw)
	}
}
