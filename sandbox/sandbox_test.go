package sandbox

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestValidateEnvRejectsForbiddenPatternsAndOversizedValues(t *testing.T) {
	forbidden := []string{
		"ARTEX_PG_DSN", "ARTEX_RUNNER_TOKEN", "artex_secret",
		"OPENAI_API_KEY", "JWT_KEY", "AUTH_TOKEN", "DB_PASSWORD", "CLIENT_SECRET",
		"PGHOST", "PGPASSWORD", "PGUSER",
		"AWS_ACCESS_KEY_ID", "GCP_PROJECT", "AZURE_CLIENT_ID",
	}
	for _, name := range forbidden {
		if err := ValidateEnv(map[string]string{name: "val"}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("ValidateEnv(%q) = %v, want ErrBadRequest", name, err)
		}
	}
	if err := ValidateEnv(map[string]string{"FOO": strings.Repeat("a", MaxEnvValueBytes+1)}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("oversized env value error = %v, want ErrBadRequest", err)
	}
	if err := ValidateEnv(map[string]string{"FOO": "bar", "HTTP_USER_AGENT": "ok"}); err != nil {
		t.Fatalf("valid env rejected: %v", err)
	}
}

func TestFilterPanelEnvKeepsWorkerPythonBytecodeEnv(t *testing.T) {
	got := FilterPanelEnv([]string{"PYTHONPYCACHEPREFIX=/workspace/c", "PYTHONDONTWRITEBYTECODE=", "PYTHONNOUSERSITE=",
		"pythonpycacheprefix=/workspace/c", "PythonDontWriteBytecode=", "pythonnousersite=", "FOO=bar"})
	if len(got) != 1 || got["FOO"] != "bar" {
		t.Fatalf("panel env = %v, want only FOO", got)
	}
}

func TestValidateEnvRefusesWorkerPythonBytecodeEnv(t *testing.T) {
	for _, k := range []string{"PYTHONPYCACHEPREFIX", "pythonpycacheprefix", "PYTHONDONTWRITEBYTECODE",
		"PythonDontWriteBytecode", "PYTHONNOUSERSITE", "pythonNoUserSite"} {
		if err := ValidateEnv(map[string]string{k: ""}); !errors.Is(err, ErrBadRequest) {
			t.Errorf("ValidateEnv(%s) = %v, want ErrBadRequest", k, err)
		}
	}
}

type fakeBackend struct {
	mu          sync.Mutex
	pingErr     error
	workers     map[string]bool
	killed      []string
	deleted     []string
	lastExecReq ExecRequest
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{workers: map[string]bool{}}
}

func (f *fakeBackend) Ping(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pingErr
}
func (f *fakeBackend) Recover(context.Context) (int, error) { return 0, nil }
func (f *fakeBackend) WorkerCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.workers)
}
func (f *fakeBackend) Exec(_ context.Context, taskID string, req ExecRequest) (ExecResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.pingErr != nil {
		return ExecResponse{}, fmt.Errorf("%w: %v", ErrDockerUnavailable, f.pingErr)
	}
	f.workers[taskID] = true
	f.lastExecReq = req
	return ExecResponse{ExitCode: 0, Stdout: "ran:" + strings.Join(req.Argv, " "), DurationMS: 5}, nil
}
func (f *fakeBackend) CancelExec(_ context.Context, taskID, _ string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	return nil
}
func (f *fakeBackend) Kill(_ context.Context, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	f.killed = append(f.killed, taskID)
	return nil
}
func (f *fakeBackend) Delete(_ context.Context, taskID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.workers[taskID] {
		return fmt.Errorf("%w: %s", ErrNotFound, taskID)
	}
	delete(f.workers, taskID)
	f.deleted = append(f.deleted, taskID)
	return nil
}

func TestRunnerHTTPAuthAndEndpoints(t *testing.T) {
	fb := newFakeBackend()
	rs, err := NewRunnerServer("super-runner-tok", "test-v1", fb)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	defer srv.Close()

	// Missing / wrong token -> 401 on EVERY route including /v1/health.
	badClient := NewClient(srv.URL, "wrong")
	if _, err := badClient.Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("health with wrong token: %v, want ErrUnauthorized", err)
	}
	noTokClient := NewClient(srv.URL, "")
	if _, err := noTokClient.Health(context.Background()); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("health without token: %v, want ErrUnauthorized", err)
	}

	cl := NewClient(srv.URL, "super-runner-tok")
	h, err := cl.Health(context.Background())
	if err != nil || !h.OK || !h.Docker || h.Version != "test-v1" || h.Workers != 0 {
		t.Fatalf("health = %+v err=%v", h, err)
	}

	// Forbidden env -> 400 (not silent drop).
	if _, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"id"},
		Env:  map[string]string{"AWS_SECRET_ACCESS_KEY": "nope"},
	}); !errors.Is(err, ErrBadRequest) {
		t.Fatalf("forbidden env err = %v, want ErrBadRequest", err)
	}

	// Valid exec -> 200.
	res, err := cl.Exec(context.Background(), "42", ExecRequest{
		Argv: []string{"bash", "-c", "id"},
		Env:  map[string]string{"FOO": "bar"},
	})
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "bash -c id") {
		t.Fatalf("exec = %+v err=%v", res, err)
	}

	// Kill unknown task -> 404; known task -> 200.
	if _, err := cl.Kill(context.Background(), "999"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("kill unknown = %v, want ErrNotFound", err)
	}
	if kr, err := cl.Kill(context.Background(), "42"); err != nil || !kr.Killed {
		t.Fatalf("kill 42 = %+v err=%v", kr, err)
	}

	// Delete known task -> 200; second delete -> 404.
	if dr, err := cl.Delete(context.Background(), "42"); err != nil || !dr.Deleted {
		t.Fatalf("delete 42 = %+v err=%v", dr, err)
	}
	if _, err := cl.Delete(context.Background(), "42"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete 42 again = %v, want ErrNotFound", err)
	}

	// Docker unreachable -> 409.
	fb.mu.Lock()
	fb.pingErr = errors.New("socket closed")
	fb.mu.Unlock()
	if _, err := cl.Health(context.Background()); !errors.Is(err, ErrDockerUnavailable) {
		t.Fatalf("health when docker down = %v, want ErrDockerUnavailable (409)", err)
	}
}

func TestEgressPolicyAndProxyAllowDenyAndDNSPinning(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	var stdoutBuf bytes.Buffer
	logger := NewEgressLogger("task-7", logFile, &stdoutBuf)
	defer logger.Close()

	// Target backend on local loopback (explicitly allowlisted via CIDR ONLY for the positive test).
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-allowed-target")
	}))
	defer targetSrv.Close()
	tu, _ := url.Parse(targetSrv.URL)
	_, portStr, _ := net.SplitHostPort(tu.Host)

	// Policy 1: domain allowlist only (no private CIDRs) — verifies metadata/RFC1918/IPv6/rebind denial.
	polStrict, err := NewEgressPolicy("task-7", []string{"allowed.example"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	polStrict.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "rebind.allowed.example":
			return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
		case "ipv6-imds.allowed.example":
			return []netip.Addr{netip.MustParseAddr("fd00:ec2::254")}, nil
		case "ipv6.allowed.example":
			return []netip.Addr{netip.MustParseAddr("2606:2800:220:1:248:1893:25c8:1946")}, nil
		case "ok.allowed.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		default:
			return nil, errors.New("nxdomain")
		}
	}

	deniedHosts := []string{
		"169.254.169.254",
		"fd00:ec2::254",
		"168.63.129.16",
		"100.100.100.200",
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"evil.example",
		"rebind.allowed.example",    // DNS rebinding to IMDS denied!
		"ipv6-imds.allowed.example", // IPv6 IMDS denied unless in ARTEX_SCOPE_CIDRS!
	}
	for _, h := range deniedHosts {
		if _, err := polStrict.ResolveAndCheck(context.Background(), h); err == nil {
			t.Errorf("host %q was unexpectedly allowed", h)
		}
	}
	if ip, err := polStrict.ResolveAndCheck(context.Background(), "ok.allowed.example"); err != nil || ip.String() != "93.184.216.34" {
		t.Fatalf("ok.allowed.example = %v %v, want 93.184.216.34", ip, err)
	}
	if ip, err := polStrict.ResolveAndCheck(context.Background(), "ipv6.allowed.example"); err != nil || ip.String() != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("ipv6.allowed.example = %v %v, want public global IPv6 allowed", ip, err)
	}

	// Policy 2: explicit CIDR 127.0.0.1/32 for live HTTP proxy & SOCKS5 proxy tests.
	polLive, err := NewEgressPolicy("task-7", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	polLive.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "app.target.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}

	ep := NewEgressProxy(polLive)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()

	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	httpCl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Allowed HTTP request through proxy.
	resp, err := httpCl.Get("http://app.target.test:" + portStr + "/")
	if err != nil {
		t.Fatalf("allowed HTTP via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-allowed-target" {
		t.Fatalf("HTTP proxy response = %d %q", resp.StatusCode, body)
	}

	// Denied metadata endpoint through HTTP proxy -> 403.
	resp2, err := httpCl.Get("http://169.254.169.254/latest/meta-data/")
	if err != nil {
		t.Fatalf("denied metadata HTTP call err: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("metadata HTTP status = %d, want 403", resp2.StatusCode)
	}

	// SOCKS5 denied metadata endpoint -> reply 0x02 (not allowed by ruleset).
	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil || greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("socks5 greet = %x err=%v", greet, err)
	}
	// CONNECT 169.254.169.254:80
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00, 0x01, 169, 254, 169, 254, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x02 {
		t.Fatalf("socks5 metadata reply = %x err=%v, want rep=0x02 (denied)", rep, err)
	}

	// Verify egress.jsonl recorded both allow and deny JSON lines.
	rawLog, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawLog), `"decision":"allow"`) || !strings.Contains(string(rawLog), `"decision":"deny"`) {
		t.Fatalf("egress.jsonl missing allow/deny records:\n%s", rawLog)
	}
}

func TestDemuxDockerStreamCapsAt1MiB(t *testing.T) {
	var raw bytes.Buffer
	writeFrame := func(stream byte, data []byte) {
		hdr := make([]byte, 8)
		hdr[0] = stream
		binary.BigEndian.PutUint32(hdr[4:8], uint32(len(data)))
		raw.Write(hdr)
		raw.Write(data)
	}
	writeFrame(1, bytes.Repeat([]byte("A"), MaxOutputBytes+128))
	writeFrame(2, []byte("err-line"))
	out, errOut, trunc, err := demuxDockerStream(&raw, MaxOutputBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !trunc || len(out) != MaxOutputBytes || errOut != "err-line" {
		t.Fatalf("demux: len(out)=%d err=%q trunc=%v", len(out), errOut, trunc)
	}
}

type composeProject struct {
	Networks map[string]struct {
		Internal bool `json:"internal"`
	} `json:"networks"`
	Services map[string]struct {
		Networks    map[string]any    `json:"networks"`
		SecurityOpt []string          `json:"security_opt"`
		Volumes     []map[string]any  `json:"volumes"`
		Environment map[string]string `json:"environment"`
	} `json:"services"`
}

// composeRendered renders the sandbox overlay with any ARTEX_DOCKER_SOCK from
// the host environment removed, then appends extra env entries.
func composeRendered(t *testing.T, extra ...string) composeProject {
	t.Helper()
	return renderComposeFiles(t, []string{"../docker-compose.yml", "../docker-compose.sandbox.yml"}, extra...)
}

func renderComposeFiles(t *testing.T, files []string, extra ...string) composeProject {
	t.Helper()
	return renderComposeWithArgs(t, files, nil, extra)
}

func renderComposeWithArgs(t *testing.T, files, composeArgs, extra []string) composeProject {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker CLI not available")
	}
	env := make([]string, 0, len(os.Environ())+3)
	for _, kv := range os.Environ() {
		// The fixture decides these, never the caller's shell: a developer with
		// ARTEX_LANDLOCK=off exported must still see the rendered default.
		if strings.HasPrefix(kv, "ARTEX_DOCKER_SOCK=") || strings.HasPrefix(kv, EnvLandlockMode+"=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "POSTGRES_PASSWORD=test", "ARTEX_RUNNER_TOKEN=testtoken", "ARTEX_JEPA_TOKEN=test-token")
	env = append(env, extra...)
	// --env-file /dev/null: Compose would otherwise also read the checkout's
	// .env, which would make the rendered fixture depend on the developer's file.
	args := []string{"compose", "--env-file", os.DevNull}
	args = append(args, composeArgs...)
	for _, file := range files {
		args = append(args, "-f", file)
	}
	cmd := exec.Command("docker", append(args, "config", "--format", "json")...)
	cmd.Env = env
	// Compose can emit warnings on stderr and sensitive values in the rendered JSON.
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker compose config failed: %v", err)
	}
	var cfg composeProject
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("unmarshal compose json: %v", err)
	}
	return cfg
}

// assertRunnerSocket pins the engine-socket boundary: only artex-runner mounts
// it, the host side is wantSource, and the in-container path stays fixed so the
// runner always dials one known socket regardless of the host engine (#742).
func assertRunnerSocket(t *testing.T, cfg composeProject, wantSource string) {
	t.Helper()
	runner, ok := cfg.Services["artex-runner"]
	if !ok {
		t.Fatal("compose has no artex-runner service")
	}
	for name, svc := range cfg.Services {
		var mounts []string
		for _, v := range svc.Volumes {
			src, _ := v["source"].(string)
			tgt, _ := v["target"].(string)
			if strings.Contains(src, "docker.sock") || strings.Contains(tgt, "docker.sock") {
				mounts = append(mounts, src+" -> "+tgt)
			}
		}
		if name != "artex-runner" {
			if len(mounts) != 0 {
				t.Fatalf("service %s must never mount an engine socket, got %v", name, mounts)
			}
			continue
		}
		want := wantSource + " -> /var/run/docker.sock"
		if len(mounts) != 1 || mounts[0] != want {
			t.Fatalf("artex-runner engine socket mount = %v, want exactly %q", mounts, want)
		}
	}
	if got := runner.Environment["DOCKER_SOCK"]; got != "/var/run/docker.sock" {
		t.Fatalf("artex-runner DOCKER_SOCK = %q, want /var/run/docker.sock", got)
	}
}

func TestComposeSandboxConfigBoundary(t *testing.T) {
	cfg := composeRendered(t)
	rn, ok := cfg.Networks["runner-net"]
	if !ok || !rn.Internal {
		t.Fatalf("runner-net must be internal: true, got %+v", cfg.Networks)
	}
	artexSvc := cfg.Services["artex"]
	if artexSvc.Environment["ARTEX_SANDBOX"] != "required" {
		t.Fatalf("artex ARTEX_SANDBOX = %q, want required", artexSvc.Environment["ARTEX_SANDBOX"])
	}
	runnerSvc := cfg.Services["artex-runner"]
	if _, hasRunnerNet := runnerSvc.Networks["runner-net"]; len(runnerSvc.Networks) != 1 || !hasRunnerNet {
		t.Fatalf("artex-runner must attach ONLY to runner-net, got %+v", runnerSvc.Networks)
	}
	// The filesystem policy must reach the runner: unset means enforce in code,
	// but compose has to forward the operator's opt-out for it to work at all.
	if got := runnerSvc.Environment[EnvLandlockMode]; got != LandlockEnforce {
		t.Fatalf("artex-runner %s = %q, want %s", EnvLandlockMode, got, LandlockEnforce)
	}
	// And the other direction: an operator's value is forwarded, not overridden.
	for _, mode := range []string{LandlockOff, LandlockRequired} {
		rendered := composeRendered(t, EnvLandlockMode+"="+mode)
		if got := rendered.Services["artex-runner"].Environment[EnvLandlockMode]; got != mode {
			t.Fatalf("artex-runner %s = %q with %s=%s", EnvLandlockMode, got, EnvLandlockMode, mode)
		}
	}
	assertRunnerSocket(t, cfg, "/var/run/docker.sock")
}

// Documented Compose overlays must merge and render, not merely parse as
// standalone YAML. docker-compose.bench.yml is excluded: it references
// gitignored local artifacts (Dockerfile.bench, bench/.env) absent in CI.
func TestComposeDocumentedOverlaysRender(t *testing.T) {
	cases := []struct {
		name    string
		files   []string
		service string
	}{
		{"base", []string{"../docker-compose.yml"}, "artex"},
		{"desktop", []string{"../docker-compose.yml", "../docker-compose.desktop.yml"}, "artex"},
		{"ghcr-desktop", []string{"../docker-compose.ghcr.yml", "../docker-compose.desktop.yml"}, "artex"},
		{"orbstack", []string{"../docker-compose.yml", "../docker-compose.desktop.yml", "../docker-compose.orbstack.yml"}, "artex-data-init"},
		{"egress", []string{"../docker-compose.yml", "../docker-compose.egress.yml"}, "egress-guard"},
		{"ghidra", []string{"../docker-compose.yml", "../docker-compose.ghidra.yml"}, "ghidra"},
		{"jepa", []string{"../docker-compose.yml", "../docker-compose.jepa.yml"}, "jepa"},
		{"ghcr-jepa", []string{"../docker-compose.ghcr.yml", "../docker-compose.jepa.yml"}, "jepa"},
		{"selinux", []string{"../docker-compose.yml", "../docker-compose.selinux.yml"}, "artex"},
		{"ghcr-selinux", []string{"../docker-compose.ghcr.yml", "../docker-compose.selinux.yml"}, "artex"},
		{"jepa-selinux", []string{"../docker-compose.yml", "../docker-compose.jepa.yml", "../docker-compose.selinux.yml", "../docker-compose.jepa-selinux.yml"}, "artex"},
		{"ghcr-jepa-selinux", []string{"../docker-compose.ghcr.yml", "../docker-compose.jepa.yml", "../docker-compose.selinux.yml", "../docker-compose.jepa-selinux.yml"}, "artex"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := renderComposeFiles(t, tc.files)
			if _, ok := cfg.Services[tc.service]; !ok {
				t.Fatalf("rendered compose has no %q service", tc.service)
			}
		})
	}
}

// TestComposeSELinuxOverlay verifies that docker-compose.selinux.yml keeps
// ./keys and panel-private ./data/private under non-overlapping private labels (:Z),
// shares only the explicit task/audit/skills subdirectories (:z), omits
// ./data/jepa when JEPA is not selected, keeps JEPA alone free of SELinux relabels,
// isolates the shared ./data/jepa mounts to docker-compose.jepa-selinux.yml, and
// scopes label=disable to artex-runner alone.
func TestComposeSELinuxOverlay(t *testing.T) {
	repoRoot, err := filepath.Abs("..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}

	assertSELinux := func(proj composeProject, svcName, target, wantSubpath, wantLabel string, wantRO bool) {
		t.Helper()
		wantSrc := filepath.Clean(filepath.Join(repoRoot, wantSubpath))
		var vol map[string]any
		for _, v := range proj.Services[svcName].Volumes {
			if tgt, _ := v["target"].(string); tgt == target {
				vol = v
				break
			}
		}
		if vol == nil {
			t.Fatalf("%s missing mount for %s", svcName, target)
		}
		if src, _ := vol["source"].(string); filepath.Clean(src) != wantSrc {
			t.Fatalf("%s %s source = %q, want %q", svcName, target, src, wantSrc)
		}
		bind, _ := vol["bind"].(map[string]any)
		if got, _ := bind["selinux"].(string); got != wantLabel {
			t.Fatalf("%s %s selinux label = %q, want %q", svcName, target, got, wantLabel)
		}
		if ro, _ := vol["read_only"].(bool); ro != wantRO {
			t.Fatalf("%s %s read_only = %v, want %v", svcName, target, ro, wantRO)
		}
	}

	assertPrivateSharedDisjoint := func(proj composeProject) {
		t.Helper()
		var privSources, sharedSources []string
		for _, svc := range proj.Services {
			for _, v := range svc.Volumes {
				typ, _ := v["type"].(string)
				if typ != "bind" {
					continue
				}
				src, _ := v["source"].(string)
				bind, _ := v["bind"].(map[string]any)
				switch lbl, _ := bind["selinux"].(string); lbl {
				case "Z":
					privSources = append(privSources, filepath.Clean(src))
				case "z":
					sharedSources = append(sharedSources, filepath.Clean(src))
				}
			}
		}
		for _, priv := range privSources {
			for _, shared := range sharedSources {
				if bindWithin(shared, priv) || bindWithin(priv, shared) {
					t.Fatalf("private :Z mount %q overlaps shared :z mount %q", priv, shared)
				}
			}
		}
	}

	assertNoMount := func(proj composeProject, svcName, target string) {
		t.Helper()
		for _, v := range proj.Services[svcName].Volumes {
			if tgt, _ := v["target"].(string); tgt == target {
				t.Fatalf("%s unexpectedly declares mount for %s: %v", svcName, target, v)
			}
		}
	}

	assertNoLabelOptExcept := func(proj composeProject, allowed string) {
		t.Helper()
		for svcName, svc := range proj.Services {
			if svcName == allowed {
				continue
			}
			for _, opt := range svc.SecurityOpt {
				if strings.HasPrefix(opt, "label=") || strings.HasPrefix(opt, "label:") {
					t.Fatalf("%s must stay SELinux-confined, got security_opt %v", svcName, svc.SecurityOpt)
				}
			}
		}
	}

	// SELinux alone: non-overlapping private ./data/private (:Z) and no ./data/jepa mount on artex.
	cfg := renderComposeFiles(t, []string{"../docker-compose.yml", "../docker-compose.selinux.yml"})
	assertRunnerSocket(t, cfg, "/var/run/docker.sock")
	assertSELinux(cfg, "artex", "/app/keys", "keys", "Z", false)
	assertSELinux(cfg, "artex", "/app/data", "data/private", "Z", false)
	assertSELinux(cfg, "artex", "/app/data/tasks", "data/tasks", "z", false)
	assertSELinux(cfg, "artex", "/app/data/egress-audit", "data/egress-audit", "z", false)
	assertSELinux(cfg, "artex", "/app/skills", "skills", "z", false)
	assertNoMount(cfg, "artex", "/app/data/jepa")
	assertSELinux(cfg, "artex-runner", "/app/data/tasks", "data/tasks", "z", false)
	assertSELinux(cfg, "artex-runner", "/app/data/egress-audit", "data/egress-audit", "z", false)
	assertSELinux(cfg, "artex-runner", "/app/skills", "skills", "z", true)
	assertPrivateSharedDisjoint(cfg)

	runnerOpts := cfg.Services["artex-runner"].SecurityOpt
	if len(runnerOpts) != 2 || runnerOpts[0] != "no-new-privileges:true" || runnerOpts[1] != "label=disable" {
		t.Fatalf("artex-runner security_opt = %v, want [no-new-privileges:true label=disable]", runnerOpts)
	}
	assertNoLabelOptExcept(cfg, "artex-runner")

	// JEPA alone: jepa-train archive mount has no SELinux relabel.
	jepaOnlyCfg := renderComposeWithArgs(t, []string{"../docker-compose.yml", "../docker-compose.jepa.yml"}, []string{"--profile", "train"}, nil)
	assertSELinux(jepaOnlyCfg, "jepa-train", "/archive", "data/jepa", "", true)
	assertNoLabelOptExcept(jepaOnlyCfg, "")

	// JEPA + SELinux + jepa-selinux companion overlay (in either order before the companion):
	// shares only ./data/jepa (:z) while ./data/private keeps :Z and jepa-model volume stays intact.
	for _, files := range [][]string{
		{"../docker-compose.yml", "../docker-compose.jepa.yml", "../docker-compose.selinux.yml", "../docker-compose.jepa-selinux.yml"},
		{"../docker-compose.yml", "../docker-compose.selinux.yml", "../docker-compose.jepa.yml", "../docker-compose.jepa-selinux.yml"},
	} {
		jepaCfg := renderComposeWithArgs(t, files, []string{"--profile", "train"}, nil)
		assertSELinux(jepaCfg, "artex", "/app/data", "data/private", "Z", false)
		assertSELinux(jepaCfg, "artex", "/app/data/jepa", "data/jepa", "z", false)
		assertSELinux(jepaCfg, "jepa-train", "/archive", "data/jepa", "z", true)
		hasModelVol := false
		for _, v := range jepaCfg.Services["jepa-train"].Volumes {
			if tgt, _ := v["target"].(string); tgt == "/data/jepa" {
				if typ, _ := v["type"].(string); typ == "volume" {
					hasModelVol = true
				}
			}
		}
		if !hasModelVol {
			t.Fatalf("jepa-train missing jepa-model volume mount in %v: %v", files, jepaCfg.Services["jepa-train"].Volumes)
		}
		assertPrivateSharedDisjoint(jepaCfg)
		assertNoLabelOptExcept(jepaCfg, "artex-runner")
	}
}

func TestRunnerPropagatesSharedSELinuxBinds(t *testing.T) {
	ws := t.TempDir()
	audit := t.TempDir()
	hostWS := "/opt/artex/data/tasks"
	hostAudit := "/opt/artex/data/egress-audit"
	cases := []struct {
		name        string
		inspect     map[string]any
		wantWork    string
		wantAudit   string
		wantCapture string
	}{
		{
			name: "shared z via Mounts Mode",
			inspect: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "bind", "Source": hostWS, "Destination": ws, "Mode": "rw,z"},
					{"Type": "bind", "Source": hostAudit, "Destination": audit, "Mode": "rw,z"},
				},
			},
			wantWork:    ":/workspace:rw,z",
			wantAudit:   ":/audit:rw,z",
			wantCapture: ":" + WorkerCaptureDir + ":ro,z",
		},
		{
			name: "shared z via HostConfig Binds",
			inspect: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "bind", "Source": hostWS, "Destination": ws},
					{"Type": "bind", "Source": hostAudit, "Destination": audit},
				},
				"HostConfig": map[string]any{
					"Binds": []string{hostWS + ":" + ws + ":z", hostAudit + ":" + audit + ":rw,z"},
				},
			},
			wantWork:    ":/workspace:rw,z",
			wantAudit:   ":/audit:rw,z",
			wantCapture: ":" + WorkerCaptureDir + ":ro,z",
		},
		{
			name: "private Z and unlabeled do not add z",
			inspect: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "bind", "Source": hostWS, "Destination": ws, "Mode": "rw,Z"},
					{"Type": "bind", "Source": hostAudit, "Destination": audit, "Mode": "rw"},
				},
			},
			wantWork:    ":/workspace:rw",
			wantAudit:   ":/audit:rw",
			wantCapture: ":" + WorkerCaptureDir + ":ro",
		},
		{
			name: "volume with mode z does not add bind z",
			inspect: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "volume", "Source": hostWS, "Destination": ws, "Mode": "rw,z"},
					{"Type": "volume", "Source": hostAudit, "Destination": audit, "Mode": "rw,z"},
				},
			},
			wantWork:    ":/workspace:rw",
			wantAudit:   ":/audit:rw",
			wantCapture: ":" + WorkerCaptureDir + ":ro",
		},
		{
			name: "only workspace shared z adds z to work only",
			inspect: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "bind", "Source": hostWS, "Destination": ws, "Mode": "rw,z"},
					{"Type": "bind", "Source": hostAudit, "Destination": audit, "Mode": "rw,Z"},
				},
			},
			wantWork:    ":/workspace:rw,z",
			wantAudit:   ":/audit:rw",
			wantCapture: ":" + WorkerCaptureDir + ":ro",
		},
		{
			name: "only audit shared z adds z to audit and capture only",
			inspect: map[string]any{
				"Mounts": []map[string]any{
					{"Type": "bind", "Source": hostWS, "Destination": ws, "Mode": "rw,Z"},
					{"Type": "bind", "Source": hostAudit, "Destination": audit, "Mode": "rw,z"},
				},
			},
			wantWork:    ":/workspace:rw",
			wantAudit:   ":/audit:rw,z",
			wantCapture: ":" + WorkerCaptureDir + ":ro,z",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			bindsByName := map[string][]string{}
			createdNets := map[string]map[string]any{}
			var mcpLabels map[string]string
			mcpID := strings.Repeat("a", 64)
			cfg := DockerConfig{
				WorkspaceRoot:     ws,
				HostWorkspaceRoot: hostWS,
				AuditRoot:         audit,
				HostAuditRoot:     hostAudit,
				CaptureUpstream:   "artex:8788",
			}
			b := newFakeDockerBackendWithConfig(t, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				p := r.URL.Path
				switch {
				case r.Method == http.MethodGet && p == "/containers/"+mcpID+"/json":
					mu.Lock()
					defer mu.Unlock()
					writeMCPInspect(w, mcpID, mcpLabels, 128<<20)
				case r.Method == http.MethodGet && strings.HasPrefix(p, "/containers/") && strings.HasSuffix(p, "/json"):
					_ = json.NewEncoder(w).Encode(tc.inspect)
				case r.Method == http.MethodGet && p == "/networks":
					_ = json.NewEncoder(w).Encode([]map[string]any{{
						"Name":   DefaultEgressNet,
						"Driver": "bridge",
						"IPAM":   map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/16", "Gateway": "172.30.0.1"}}},
					}})
				case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
					name := strings.TrimPrefix(p, "/networks/")
					mu.Lock()
					spec, ok := createdNets[name]
					mu.Unlock()
					if !ok {
						w.WriteHeader(http.StatusNotFound)
						return
					}
					_ = json.NewEncoder(w).Encode(spec)
				case r.Method == http.MethodPost && p == "/networks/create":
					var spec map[string]any
					_ = json.NewDecoder(r.Body).Decode(&spec)
					if name, _ := spec["Name"].(string); name != "" {
						mu.Lock()
						createdNets[name] = spec
						mu.Unlock()
					}
					_, _ = w.Write([]byte("{}"))
				case r.Method == http.MethodPost && strings.HasSuffix(p, "/connect"):
					w.WriteHeader(http.StatusNoContent)
				case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
					w.WriteHeader(http.StatusNotFound)
				case r.Method == http.MethodPost && p == "/containers/create":
					var spec struct {
						Labels     map[string]string
						HostConfig struct {
							Binds []string
						}
					}
					_ = json.NewDecoder(r.Body).Decode(&spec)
					name := r.URL.Query().Get("name")
					id := "cid-" + name
					mu.Lock()
					bindsByName[name] = spec.HostConfig.Binds
					if strings.HasPrefix(name, "artex-mcp-") {
						mcpLabels = spec.Labels
						id = mcpID
					}
					mu.Unlock()
					_ = json.NewEncoder(w).Encode(map[string]string{"Id": id})
				case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
					w.WriteHeader(http.StatusNoContent)
				default:
					http.NotFound(w, r)
				}
			}))

			tcTask, err := b.ensureTask(context.Background(), "t1", nil, nil, nil)
			if err != nil {
				t.Fatalf("ensureTask: %v", err)
			}
			tcTask.capture = true
			profile := MCPProfile{Image: "tools:test", Command: "/bin/sh", MemoryMiB: 128}
			m := &mcpContainer{}
			if tcTask.mcps == nil {
				tcTask.mcps = map[string]*mcpContainer{}
			}
			tcTask.mcps["tools"] = m
			if _, err := b.ensureMCP(context.Background(), tcTask, "tools", m, profile, tcTask.admissionSnapshot()); err != nil {
				t.Fatalf("ensureMCP: %v", err)
			}

			mu.Lock()
			proxyBinds := bindsByName[ProxyName("t1")]
			workerBinds := bindsByName["artex-worker-t1"]
			mcpBinds := bindsByName[mcpContainerName("t1", "tools")]
			mu.Unlock()

			taskWS := filepath.Join(hostWS, "t1")
			taskAudit := filepath.Join(hostAudit, "t1")
			taskCapture := filepath.Join(hostAudit, "_capture-ca", "t1")
			if want := taskAudit + tc.wantAudit; !slices.Contains(proxyBinds, want) {
				t.Fatalf("proxy binds = %v, want %q", proxyBinds, want)
			}
			if want := taskWS + tc.wantWork; !slices.Contains(workerBinds, want) {
				t.Fatalf("worker binds = %v, want %q", workerBinds, want)
			}
			if want := taskCapture + tc.wantCapture; !slices.Contains(workerBinds, want) {
				t.Fatalf("worker capture binds = %v, want %q", workerBinds, want)
			}
			if want := taskWS + tc.wantWork; !slices.Contains(mcpBinds, want) {
				t.Fatalf("mcp binds = %v, want %q", mcpBinds, want)
			}
			if want := taskCapture + tc.wantCapture; !slices.Contains(mcpBinds, want) {
				t.Fatalf("mcp capture binds = %v, want %q", mcpBinds, want)
			}
		})
	}
}

func TestGHCRComposeLandlockSettings(t *testing.T) {
	cfg := renderComposeFiles(t, []string{"../docker-compose.ghcr.yml"}, "ARTEX_LANDLOCK=required")
	if got := cfg.Services["artex-runner"].Environment["ARTEX_LANDLOCK"]; got != "required" {
		t.Fatalf("GHCR runner mode = %q, want required", got)
	}
}

// The compatibility overlay can mask a missing key in the base file.
func TestComposeLandlockSettings(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml", "docker-compose.sandbox.yml"} {
		raw, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		var project struct {
			Services map[string]struct{ Environment map[string]string }
		}
		if err := yaml.Unmarshal(raw, &project); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		const want = "${ARTEX_LANDLOCK:-enforce}"
		if got := project.Services["artex-runner"].Environment[EnvLandlockMode]; got != want {
			t.Errorf("%s: %s = %q, want %q", file, EnvLandlockMode, got, want)
		}
	}
}

func TestComposeCostBudgetEnvForwarding(t *testing.T) {
	wantVars := []string{
		"ARTEX_TASK_BUDGET_COST",
		"ARTEX_TASK_BUDGET_USD",
		"ARTEX_INTENT_BUDGET_COST",
		"ARTEX_INTENT_BUDGET_USD",
		"ARTEX_BUDGET_CACHE_FACTOR",
	}
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml"} {
		raw, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		var project struct {
			Services map[string]struct{ Environment map[string]string }
		}
		if err := yaml.Unmarshal(raw, &project); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		env := project.Services["artex"].Environment
		for _, k := range wantVars {
			want := "${" + k + ":-}"
			if got := env[k]; got != want {
				t.Errorf("%s: artex environment %s = %q, want %q", file, k, got, want)
			}
		}
	}
}

func TestComposeCDPHarvestEnvForwarding(t *testing.T) {
	for _, file := range []string{"docker-compose.yml", "docker-compose.ghcr.yml"} {
		raw, err := os.ReadFile("../" + file)
		if err != nil {
			t.Fatal(err)
		}
		var project struct {
			Services map[string]struct{ Environment map[string]string }
		}
		if err := yaml.Unmarshal(raw, &project); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if got, want := project.Services["artex"].Environment["ARTEX_CDP_HARVEST"], "${ARTEX_CDP_HARVEST:-}"; got != want {
			t.Errorf("%s: artex environment ARTEX_CDP_HARVEST = %q, want %q", file, got, want)
		}
	}
}

// TestComposeRunnerSocketIsConfigurable covers the rootless Podman case (#742):
// the host side follows ARTEX_DOCKER_SOCK while the in-container path does not.
func TestComposeRunnerSocketIsConfigurable(t *testing.T) {
	const sock = "/run/user/1000/podman/podman.sock"
	cfg := composeRendered(t, "ARTEX_DOCKER_SOCK="+sock)
	assertRunnerSocket(t, cfg, sock)
}

// TestDockerBackendRejectsUnsafeExistingNetwork verifies ensureNetwork fails
// closed if a pre-existing artex-task-<id> network is not internal=true or
// lacks runner-owned labels.
func TestDockerBackendRejectsUnsafeExistingNetwork(t *testing.T) {
	cases := []struct {
		name     string
		internal bool
		labels   map[string]string
		wantErr  bool
	}{
		{
			name:     "non_internal_rejected",
			internal: false,
			labels:   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"},
			wantErr:  true,
		},
		{
			name:     "missing_runner_labels_rejected",
			internal: true,
			labels:   map[string]string{},
			wantErr:  true,
		},
		{
			name:     "wrong_task_label_rejected",
			internal: true,
			labels:   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "other"},
			wantErr:  true,
		},
		{
			name:     "valid_internal_runner_network_accepted",
			internal: true,
			labels:   map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "t1"},
			wantErr:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sock := filepath.Join(t.TempDir(), "docker.sock")
			ln, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/networks/") {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"Name":     "artex-task-t1",
						"Internal": tc.internal,
						"Driver":   "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": tc.labels,
					})
					return
				}
				w.WriteHeader(http.StatusNotFound)
			})}
			go func() { _ = srv.Serve(ln) }()
			t.Cleanup(func() {
				_ = srv.Close()
				_ = ln.Close()
			})

			b := NewDockerBackend(DockerConfig{SocketPath: sock})
			err = b.ensureNetwork(context.Background(), "artex-task-t1", true, "t1")
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error for %s, got %v", tc.name, err)
			}
		})
	}
}

// TestDockerBackendRecreatesDeadWorker verifies that if startContainer fails
// on a cached dead worker container, ensureTask removes it and creates a fresh
// worker container rather than returning the stale ID.
func TestDockerBackendRecreatesDeadWorker(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var workerCreates atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Driver":   "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "tdead"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && p == "/containers/dead-worker/start":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("no such container"))
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && p == "/containers/create":
			name := r.URL.Query().Get("name")
			if strings.HasPrefix(name, "artex-worker-") {
				n := workerCreates.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": fmt.Sprintf("fresh-worker-%d", n)})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	ws := t.TempDir()
	au := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
	})
	b.tasks["tdead"] = &taskContainers{
		taskID:    "tdead",
		workerID:  "dead-worker",
		proxyID:   "live-proxy",
		netName:   "artex-task-tdead",
		scopeHash: scopeFingerprint(nil, nil, nil),
	}

	tc, err := b.ensureTask(context.Background(), "tdead", nil, nil, nil)
	if err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}
	if tc.workerID != "fresh-worker-1" {
		t.Fatalf("expected recreated worker ID fresh-worker-1, got %q", tc.workerID)
	}
	if workerCreates.Load() != 1 {
		t.Fatalf("expected 1 worker create call, got %d", workerCreates.Load())
	}
}

// TestDockerBackendWorkerPythonBytecodeEnv pins the worker env that keeps Python
// from loading a __pycache__ shipped in /workspace.
func TestDockerBackendWorkerPythonBytecodeEnv(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var workerEnv []string
	var workerTmpfs map[string]string
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/networks":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"Name": "egress-net", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}}}},
				{"Name": "artex-task-tpy", "Driver": "bridge", "IPAM": map[string]any{"Config": []map[string]string{{"Subnet": "172.31.0.0/24", "Gateway": "172.31.0.1"}}}},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/artex-task-"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"Internal": true,
				"Driver":   "bridge", "Options": fakeIsolatedBridgeOptions(), "Labels": map[string]string{LabelManagedBy: ManagedByRunner, LabelTask: "tpy"},
			})
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/networks/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"Internal": false, "Labels": map[string]string{}})
		case r.Method == http.MethodPost && p == "/containers/create":
			if strings.HasPrefix(r.URL.Query().Get("name"), "artex-worker-") {
				var spec struct {
					Env        []string
					HostConfig struct{ Tmpfs map[string]string }
				}
				_ = json.NewDecoder(r.Body).Decode(&spec)
				mu.Lock()
				workerEnv = spec.Env
				workerTmpfs = spec.HostConfig.Tmpfs
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]string{"Id": "worker-1"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "proxy-1"})
		case r.Method == http.MethodDelete && strings.HasPrefix(p, "/containers/"):
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && strings.HasSuffix(p, "/start"):
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	ws := t.TempDir()
	au := t.TempDir()
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		WorkspaceRoot:     ws,
		HostWorkspaceRoot: ws,
		AuditRoot:         au,
		HostAuditRoot:     au,
	})
	if _, err := b.ensureTask(context.Background(), "tpy", nil, nil, nil); err != nil {
		t.Fatalf("ensureTask failed: %v", err)
	}

	mu.Lock()
	env := workerEnv
	tmpfs := workerTmpfs
	mu.Unlock()
	for _, want := range []string{
		"PYTHONPYCACHEPREFIX=/usr/local/lib/artex-pycache",
		"PYTHONDONTWRITEBYTECODE=1",
		"PYTHONNOUSERSITE=1",
	} {
		found := false
		for _, kv := range env {
			if kv == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("worker env missing %q: %v", want, env)
		}
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "PYTHONSAFEPATH=") {
			t.Fatalf("worker env sets %q; sibling imports from /workspace would break", kv)
		}
	}
	// py_compile on a workspace file writes under the prefix; the stdlib part must stay read-only.
	for _, dir := range []string{"/workspace", "/tmp", "/home/exec"} {
		if _, ok := tmpfs[WorkerPycachePrefix+dir]; !ok {
			t.Fatalf("no writable pycache subtree for %s: %v", dir, tmpfs)
		}
	}
	if _, ok := tmpfs[WorkerPycachePrefix]; ok {
		t.Fatalf("pycache prefix root is writable, stdlib cache could be replaced: %v", tmpfs)
	}
}
