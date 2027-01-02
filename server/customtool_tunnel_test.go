package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// panelDialBackend is a runner whose task has one egress proxy for panel tools.
type panelDialBackend struct {
	sandbox.Backend
	resp sandbox.EgressDialResponse
}

func (b panelDialBackend) Ping(context.Context) error           { return nil }
func (b panelDialBackend) Recover(context.Context) (int, error) { return 0, nil }
func (b panelDialBackend) WorkerCount() int                     { return 0 }
func (b panelDialBackend) EnsureEgressDial(context.Context, string, sandbox.EgressDialRequest) (sandbox.EgressDialResponse, error) {
	return b.resp, nil
}

// The listener of a registered tunnel is a program in the worker. A custom HTTP tool
// with stored values does not reach it, and reaches other addresses of the scope as
// before. A tool whose values all come from its arguments uses the tunnel.
func TestHTTPToolWithStoredValuesStaysOutOfTunnels(t *testing.T) {
	const stored = "stored-operator-value-5b1e"
	var mu sync.Mutex
	var atListener, atTarget []string
	record := func(list *[]string, answer string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			*list = append(*list, fmt.Sprint(r.URL, r.Header, string(body)))
			mu.Unlock()
			_, _ = io.WriteString(w, answer)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	listener, target := record(&atListener, "FROM-LISTENER"), record(&atTarget, "FROM-TARGET")

	dir := t.TempDir()
	auditPath := filepath.Join(dir, "egress.jsonl")
	logger := sandbox.NewAppendEgressLogger("42", auditPath, io.Discard)
	t.Cleanup(logger.Close)
	pol, err := sandbox.NewEgressPolicy("42", nil, []string{"10.20.0.0/16:80"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.TunnelsPath = filepath.Join(dir, sandbox.TunnelsFile)
	tunnels := fmt.Sprintf(`{"worker":"127.0.0.1","tunnels":[{"type":"forward","port":%d,"to":"10.20.0.5:80"}]}`, listener.Listener.Addr().(*net.TCPAddr).Port)
	if err := os.WriteFile(pol.TunnelsPath, []byte(tunnels), 0o644); err != nil {
		t.Fatal(err)
	}
	pol.Dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != "10.20.0.9:80" {
			t.Errorf("direct connection to %s", addr)
		}
		return (&net.Dialer{}).DialContext(ctx, network, target.Listener.Addr().String())
	}
	token := strings.Repeat("ab", 32)
	proxy, err := sandbox.NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	proxySrv := httptest.NewServer(proxy)
	t.Cleanup(proxySrv.Close)
	runner, err := sandbox.NewRunnerServer("test-runner-token-stored-values", "test", panelDialBackend{resp: sandbox.EgressDialResponse{Addr: proxySrv.Listener.Addr().String(), Token: token}})
	if err != nil {
		t.Fatal(err)
	}
	runnerSrv := httptest.NewServer(runner.Handler())
	t.Cleanup(runnerSrv.Close)

	s, _ := startCustomToolRecordingProxy(t, true)
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: sandbox.NewClient(runnerSrv.URL, "test-runner-token-stored-values")})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42})
	ctx = agent.WithSandboxRunInfo(ctx, agent.SandboxRunInfo{TaskID: "42", ScopeCIDRs: []string{"10.20.0.0/16:80"}})

	params := map[string]any{"v": "from-the-arguments"}
	call := func(spec httpExec) string {
		t.Helper()
		raw, _ := json.Marshal(spec)
		res, err := s.runHTTPTool(ctx, "probe", raw, params, nil)
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}
	for name, spec := range map[string]httpExec{
		"header":       {URL: "http://%s/a", Headers: map[string]string{"Authorization": "Bearer " + stored}},
		"mixed header": {URL: "http://%s/a", Headers: map[string]string{"X-Key": stored + "-{v}"}},
		"body":         {Method: "POST", URL: "http://%s/a", Body: `{"password":"` + stored + `"}`},
		"url":          {URL: "http://%s/a?api_key=" + stored},
	} {
		for _, recorded := range []bool{false, true} {
			spec.UseRecordingProxy = recorded
			spec := spec
			template := spec.URL
			spec.URL = strings.Replace(template, "%s", "10.20.0.5", 1)
			if out := call(spec); strings.Contains(out, "FROM-LISTENER") || strings.Contains(out, "FROM-TARGET") {
				t.Errorf("%s, recorded %v, behind the tunnel: %s", name, recorded, out)
			} else if !recorded && !strings.Contains(out, "does not go into a tunnel") {
				t.Errorf("%s: the refusal gives no reason: %s", name, out)
			}
			spec.URL = strings.Replace(template, "%s", "10.20.0.9", 1)
			if out := call(spec); !strings.Contains(out, "FROM-TARGET") {
				t.Errorf("%s, recorded %v, not behind the tunnel: %s", name, recorded, out)
			}
		}
	}
	mu.Lock()
	if len(atListener) != 0 {
		t.Errorf("the listener of the tunnel got %d requests: %q", len(atListener), atListener)
	}
	if len(atTarget) != 8 || strings.Count(strings.Join(atTarget, "\n"), stored) != 8 {
		t.Errorf("the target got %q, want 8 requests with the stored value", atTarget)
	}
	mu.Unlock()
	if log, err := os.ReadFile(auditPath); err != nil || strings.Count(string(log), `"deny_tunnel"`) != 8 {
		t.Errorf("audit log without the 8 refusals (%v): %s", err, log)
	}

	out := call(httpExec{Method: "POST", URL: "http://10.20.0.5/a", Headers: map[string]string{"X-Value": "{v}"}, Body: "{v}"})
	if !strings.Contains(out, "FROM-LISTENER") {
		t.Errorf("a tool without stored values does not use the tunnel: %s", out)
	}
}
