package sandbox

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// OrbStack can still report Running=true for a moment after the exec attach
// stream closes. execContainer must poll the inspect endpoint instead of
// failing the whole exec as "cannot prove exec completed".
func TestExecContainerPollsUntilInspectReportsCompletion(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	b := NewDockerBackend(DockerConfig{WorkspaceRoot: root, AuditRoot: root})
	var inspects atomic.Int32
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /containers/w1/exec":
			_ = json.NewEncoder(w).Encode(map[string]string{"Id": "exec-1"})
		case "POST /exec/exec-1/start":
			w.WriteHeader(http.StatusOK)
		case "GET /exec/exec-1/json":
			if inspects.Add(1) < 3 {
				_, _ = w.Write([]byte(`{"ExitCode":0,"Running":true}`))
				return
			}
			_, _ = w.Write([]byte(`{"ExitCode":0,"Running":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(fake.Close)
	transport := b.http.Transport.(*http.Transport)
	transport.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", fake.Listener.Addr().String())
	}
	t.Cleanup(transport.CloseIdleConnections)

	res, err := b.execContainer(ctx, "w1", ExecRequest{Argv: []string{"true"}, TimeoutMS: 1000}, func(context.Context) error { return nil }, "")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("execContainer = %+v, %v; want exit 0 after inspect polling", res, err)
	}
	if n := inspects.Load(); n < 3 {
		t.Fatalf("inspect called %d times, want >= 3", n)
	}
}
