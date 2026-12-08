package sandbox

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CAIXA-6/O6 topology: with the capture chain configured the sidecar MUST be
// created on the PANEL network — its default route then exits through the
// panel's bridge (a rotating WAN path that reaches the customer CDN), while
// egress-net alone was pinned to one exit that could not. The worker keeps
// reaching the sidecar over the task network (secondary attach).
func TestSidecarCreatedOnPanelNetworkWhenCaptureChainSet(t *testing.T) {
	f := &fakeDocker{}
	sock := filepath.Join(fakeSockDir(t), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	// O base passou a listar redes antes de criar o sidecar (proxyNeverList: as
	// CIDRs que o proxy NUNCA lista vêm das subnets da egress-net e da task
	// net). O fakeDocker histórico não conhece GET /networks, então este teste
	// responde só essa rota com o mesmo corpus do docker_never_test.go e deixa
	// o resto cair no fake — assim a asserção continua sendo sobre o payload de
	// create do sidecar, não sobre a listagem.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/networks" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(dockerNets))
			return
		}
		f.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	// Compose-shaped workspace root with the panel CA bundle next to it:
	// <tmp>/data/tasks + <tmp>/data/traffic/_ca (O6 worker trust fix).
	tmp := t.TempDir()
	wsRoot := filepath.Join(tmp, "data", "tasks")
	caDir := filepath.Join(tmp, "data", "traffic", "_ca")
	for _, d := range []string{wsRoot, caDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(caDir, "full-ca-bundle.pem"), []byte("-----BEGIN CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		MainNet:           "panel-net",
		CaptureUpstream:   "artex:8788",
		EgressNet:         "egress-net",
		HostWorkspaceRoot: wsRoot,
		WorkspaceRoot:     "/app/data/tasks",
	})

	// The fake answers 404 to most routes; what matters here is the recorded
	// CREATE payload, so the returned error is tolerated.
	_, _ = b.ensureTask(context.Background(), "12", []string{"kingss.bet"}, nil)

	found := false
	for _, body := range f.creates {
		if strings.Contains(body, `"NetworkMode":"panel-net"`) &&
			strings.Contains(body, `ARTEX_CAPTURE_UPSTREAM=artex:8788`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("no proxy create on panel-net carrying the capture env; creates=%d calls=%v", len(f.creates), f.calls)
	}
	// The task network must join as a secondary attach: that is where the
	// worker resolves the sidecar name.
	if !f.seen("POST /networks/artex-task-12/connect") {
		t.Fatalf("sidecar never joined the task network; calls=%v", f.calls)
	}
	// O6 worker trust: the re-signing parent forces the panel CA into the
	// worker (bind + SSL_CERT_FILE family), otherwise every HTTPS tool call
	// dies on certificate verification.
	trust := false
	for _, body := range f.creates {
		if strings.Contains(body, "SSL_CERT_FILE=/artex-ca/full-ca-bundle.pem") && strings.Contains(body, ":/artex-ca:ro") {
			trust = true
		}
	}
	if !trust {
		t.Fatalf("worker create carries no CA trust env/bind; creates=%d", len(f.creates))
	}
}

// Production shape: compose sends ARTEX_HOST_WORKSPACE_ROOT as the RELATIVE
// "./data/tasks" (env vars are not translated by compose), and the runner runs
// INSIDE its container where that relative path resolves against the container
// CWD — where data/traffic is not mounted. The old captureCADirHost stat'd the
// unresolved path, got "", and silently dropped the whole CA wiring: worker-24
// came up without /artex-ca and every curl died with
// "(77) error setting certificate file". The resolver that hostTaskDir uses
// (inspect own container mounts -> absolute HOST source) must feed the CA dir
// too.
func TestWorkerCATrustResolvedViaContainerMountInspect(t *testing.T) {
	f := &fakeDocker{}
	sock := filepath.Join(fakeSockDir(t), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	hostName, _ := os.Hostname()
	tmp := t.TempDir()
	wsRoot := filepath.Join(tmp, "data", "tasks") // absolute HOST path (what the mount reports)
	caDir := filepath.Join(tmp, "data", "traffic", "_ca")
	for _, d := range []string{wsRoot, caDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(caDir, "full-ca-bundle.pem"), []byte("-----BEGIN CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/networks" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(dockerNets))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/containers/"+hostName+"/json" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"Mounts":[{"Source":"` + strings.ReplaceAll(wsRoot, `\`, `\\`) + `","Destination":"/app/data/tasks"}]}`))
			return
		}
		f.ServeHTTP(w, r)
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})

	b := NewDockerBackend(DockerConfig{
		SocketPath:        sock,
		MainNet:           "panel-net",
		CaptureUpstream:   "artex:8788",
		EgressNet:         "egress-net",
		HostWorkspaceRoot: "./data/tasks", // relative, exactly what compose exports
		WorkspaceRoot:     "/app/data/tasks",
	})

	_, _ = b.ensureTask(context.Background(), "12", []string{"kingss.bet"}, nil)

	trust := false
	for _, body := range f.creates {
		if strings.Contains(body, "SSL_CERT_FILE=/artex-ca/full-ca-bundle.pem") && strings.Contains(body, ":/artex-ca:ro") {
			trust = true
		}
	}
	if !trust {
		t.Fatalf("relative HostWorkspaceRoot lost the CA wiring (mount inspect not consulted); creates=%d calls=%v", len(f.creates), f.calls)
	}
}
