package sandbox

import (
	"context"
	"net"
	"net/http"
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
}
