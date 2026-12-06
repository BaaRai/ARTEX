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
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	b := NewDockerBackend(DockerConfig{
		SocketPath:      sock,
		MainNet:         "panel-net",
		CaptureUpstream: "artex:8788",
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
