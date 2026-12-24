package server

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// The external-driver lane over the REAL container sandbox: the runner's HTTP
// server (sandbox.RunnerServer) with the Docker backend, the real
// sandbox.Client, the real worker and egress-proxy images. Two inert
// external-driver tasks (no planner, no model, nothing scheduled) run their
// calls through the lane only. The fixture is closed: the egress network must
// be created beforehand as an internal network (docker network create
// --internal), so the task's proxy has no route out whatever its scope says.
//
// Enable with ARTEX_SANDBOX_DOCKER_TEST=1 and set:
//
//	ARTEX_E2E_WORKER_IMAGE, ARTEX_E2E_PROXY_IMAGE  the built images
//	ARTEX_E2E_EGRESS_NET                           the pre-created internal network
//	ARTEX_E2E_ROOT                                 a directory with the same path on the
//	                                               Docker host and in the test (bind mounts)
func TestExternalDriverDockerSandboxIsolationAndCancel(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 (and the ARTEX_E2E_* variables) to run the lane over a live Docker sandbox")
	}
	env := func(k string) string {
		v := os.Getenv(k)
		if v == "" {
			t.Fatalf("%s is not set", k)
		}
		return v
	}
	root, egressNet := env("ARTEX_E2E_ROOT"), env("ARTEX_E2E_EGRESS_NET")
	ws, audit := filepath.Join(root, "tasks"), filepath.Join(root, "audit")
	for _, d := range []string{ws, audit} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{
		WorkerImage: env("ARTEX_E2E_WORKER_IMAGE"), ProxyImage: env("ARTEX_E2E_PROXY_IMAGE"),
		WorkspaceRoot: ws, HostWorkspaceRoot: ws, AuditRoot: audit, HostAuditRoot: audit,
		TaskNetPrefix: "artex-e2e-drv-", EgressNet: egressNet,
	})
	if err := backend.Ping(context.Background()); err != nil {
		t.Fatalf("docker ping: %v", err)
	}
	const runnerToken = "e2e-runner-token-0123456789abcdef"
	rs, err := sandbox.NewRunnerServer(runnerToken, "e2e", backend)
	if err != nil {
		t.Fatal(err)
	}
	runnerHTTP := httptest.NewServer(rs.Handler())
	t.Cleanup(runnerHTTP.Close)
	client := sandbox.NewClient(runnerHTTP.URL, runnerToken)

	g := newGateServer(t)
	g.s.sandboxMode, g.s.sandboxClient = sandbox.ModeRequired, client
	g.s.engine.SetSandbox(client, sandbox.ModeRequired, root)
	prev := agent.CurrentSandboxExecutor()
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: client})
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })
	f := &driverFixture{gateServer: g, tokens: map[string]string{}, stop: liveContext(t, g)}

	newTask := func() string {
		id, _ := f.createExternal(t, "")
		// The worker runs as uid 10001; a production runner prepares these as root.
		for _, d := range []string{filepath.Join(ws, id), filepath.Join(audit, id)} {
			if err := os.MkdirAll(d, 0o777); err != nil {
				t.Fatal(err)
			}
			_ = os.Chmod(d, 0o777)
		}
		t.Cleanup(func() { _ = backend.Delete(context.Background(), id) })
		return id
	}
	a, b := newTask(), newTask()
	bash := func(id, cmd string) map[string]any {
		t.Helper()
		code, body := f.call(t, id, "Bash", fmt.Sprintf(`{"command":%q,"timeout":60000}`, cmd), 0)
		if code != 200 {
			t.Fatalf("Bash on task %s: %d %v", id, code, body)
		}
		return body
	}
	out := func(body map[string]any) string { return fmt.Sprint(body["output"]) }

	// 1. The call runs in task A's container, as the unprivileged worker user.
	r := bash(a, "echo A_ONLY > /workspace/a.txt; echo UID=$(id -u); cat /workspace/a.txt")
	if r["status"] != "done" || !strings.Contains(out(r), "UID=10001") || !strings.Contains(out(r), "A_ONLY") {
		t.Fatalf("call on A: %v", r)
	}
	// 2. Task B's container does not see A's file.
	// The processes are checked in step 4, while A runs one.
	r = bash(b, "test -e /workspace/a.txt && echo SEES_A || echo NO_A; ls /workspace")
	if r["status"] != "done" || !strings.Contains(out(r), "NO_A") || strings.Contains(out(r), "SEES_A") {
		t.Fatalf("call on B: %v", r)
	}
	// 3. Closed: with the guard not seeing the address (it is built at run
	// time), the sandbox still has no route out, direct or through the proxy.
	r = bash(a, `python3 - <<'EOF'
import socket, urllib.request
addr = ".".join(["1"] * 4)
try:
    socket.create_connection((addr, 80), 5); print("DIRECT=OPEN")
except OSError:
    print("DIRECT=CLOSED")
try:
    urllib.request.urlopen("http://" + addr + "/", timeout=8); print("PROXY=OPEN")
except Exception:
    print("PROXY=CLOSED")
EOF`)
	if r["status"] != "done" || !strings.Contains(out(r), "DIRECT=CLOSED") || !strings.Contains(out(r), "PROXY=CLOSED") {
		t.Fatalf("network from A: %v", r)
	}

	// 4. Cancellation: a long call on A, then the task is paused.
	marker := filepath.Join(ws, a, "started")
	done := f.callAsync(t, a, `{"command":"touch /workspace/started; sleep 300; echo NOT_CANCELLED","timeout":600000}`)
	deadline := time.Now().Add(60 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the long call never started in the container")
		}
		time.Sleep(200 * time.Millisecond)
	}
	// Control for the check after the pause: the command runs now.
	alive, err := client.Exec(context.Background(), a, sandbox.ExecRequest{
		Argv: []string{"bash", "-c", "pgrep -f 'slee[p] 300' >/dev/null && echo SLEEP_ALIVE || echo SLEEP_GONE"}, Workdir: "/workspace", TimeoutMS: 30000,
	})
	if err != nil || !strings.Contains(alive.Stdout, "SLEEP_ALIVE") {
		t.Fatalf("before the pause: %+v %v", alive, err)
	}
	// B's container does not see it. A probe that fails is not an answer.
	r = bash(b, "pgrep -f 'slee[p] 300' >/dev/null; case $? in 0) echo SLEEP_ALIVE;; 1) echo SLEEP_GONE;; *) echo PROBE_FAILED;; esac")
	if r["status"] != "done" || !strings.Contains(out(r), "SLEEP_GONE") {
		t.Fatalf("A's process seen from B, or the probe failed: %v", r)
	}
	// A second call on the busy task is refused.
	if code, body := f.call(t, a, "Bash", `{"command":"echo second"}`, 0); code != 409 {
		t.Fatalf("second call on busy A: %d %v", code, body)
	}
	pausedAt := time.Now()
	if code, body := f.do(t, "POST", "/api/tasks/"+a+"/control", `{"action":"pause"}`); code != 200 {
		t.Fatalf("pause A: %d %v", code, body)
	}
	res := waitResult(t, done)
	if res.code != 200 || res.body["status"] != "cancelled" || strings.Contains(fmt.Sprint(res.body), "NOT_CANCELLED") {
		t.Fatalf("long call at pause: %d %v", res.code, res.body)
	}
	t.Logf("long call cancelled %v after the pause", res.at.Sub(pausedAt))
	// The command is gone from A's container (checked through the runner
	// directly: the paused task takes no driver call).
	// The pattern does not match its own command line.
	ps, err := client.Exec(context.Background(), a, sandbox.ExecRequest{
		Argv: []string{"bash", "-c", "pgrep -f 'slee[p] 300' >/dev/null && echo SLEEP_ALIVE || echo SLEEP_GONE"}, Workdir: "/workspace", TimeoutMS: 30000,
	})
	if err != nil || !strings.Contains(ps.Stdout, "SLEEP_GONE") {
		t.Fatalf("after the pause: %+v %v", ps, err)
	}
	if code, body := f.call(t, a, "Bash", `{"command":"echo after"}`, 0); code != 409 {
		t.Fatalf("call on paused A: %d %v", code, body)
	}
	// B was not affected and still runs.
	if r := bash(b, "echo B_STILL_RUNS"); r["status"] != "done" || !strings.Contains(out(r), "B_STILL_RUNS") {
		t.Fatalf("B after A's pause: %v", r)
	}
	// 5. Deleting A while nothing runs completes and removes its sandbox.
	if code, body := f.do(t, "DELETE", "/api/tasks/"+a, ""); code != 200 {
		t.Fatalf("delete A: %d %v", code, body)
	}
	if code, _ := f.call(t, a, "Bash", `{"command":"echo x"}`, 0); code != 404 {
		t.Fatalf("call on deleted A: %d", code)
	}
}
