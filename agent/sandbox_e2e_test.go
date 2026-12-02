package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/sandbox"
)

// TestSandboxBashThroughRunnerToWorker drives the real chain without an LLM:
// sandboxBashTool -> ExecInSandbox -> HTTP client -> runner handler -> Docker -> worker.
// Enable with ARTEX_SANDBOX_DOCKER_TEST=1 after building artex-worker:local and artex-egress-proxy:local.
func TestSandboxBashThroughRunnerToWorker(t *testing.T) {
	if os.Getenv("ARTEX_SANDBOX_DOCKER_TEST") != "1" {
		t.Skip("set ARTEX_SANDBOX_DOCKER_TEST=1 to run the live panel-to-worker test")
	}
	wsRoot, auditRoot := t.TempDir(), t.TempDir()
	_ = os.Chmod(wsRoot, 0o755)
	_ = os.Chmod(auditRoot, 0o755)
	backend := sandbox.NewDockerBackend(sandbox.DockerConfig{
		SocketPath:        "/var/run/docker.sock",
		WorkerImage:       sandbox.DefaultWorkerImage,
		ProxyImage:        sandbox.DefaultProxyImage,
		WorkspaceRoot:     wsRoot,
		HostWorkspaceRoot: wsRoot,
		AuditRoot:         auditRoot,
		HostAuditRoot:     auditRoot,
		TaskNetPrefix:     "artex-test-task-",
		EgressNet:         "artex-test-egress-net",
	})
	if err := backend.Ping(context.Background()); err != nil {
		t.Fatalf("docker ping failed: %v", err)
	}
	const token = "e2e-token"
	rs, err := sandbox.NewRunnerServer(token, "test", backend)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(rs.Handler())
	t.Cleanup(srv.Close)

	taskID := fmt.Sprintf("e2ep-%d", os.Getpid())
	taskDir := filepath.Join(wsRoot, taskID)
	for _, d := range []string{taskDir, filepath.Join(auditRoot, taskID)} {
		if err := os.MkdirAll(d, 0o777); err != nil { // writable by the worker uid when the test is not root
			t.Fatal(err)
		}
		_ = os.Chmod(d, 0o777)
	}
	t.Cleanup(func() { _ = backend.Delete(context.Background(), taskID) })

	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: sandbox.NewClient(srv.URL, token)})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskID, TaskDir: taskDir})
	bash := &sandboxBashTool{CoreTool: actool.NewBash()}
	run := func(cmd string) string {
		raw, _ := json.Marshal(map[string]any{"command": cmd, "timeout_ms": 40000})
		res, err := bash.Call(ctx, raw, &actool.ToolContext{WorkingDir: taskDir})
		if err != nil {
			t.Fatal(err)
		}
		return res.Flatten()
	}

	if out := run("id -u; echo viaworker > /workspace/f.txt; cat /workspace/f.txt"); !strings.Contains(out, "30002") || !strings.Contains(out, "viaworker") {
		t.Fatalf("Bash did not run in the worker as the tool uid: %q", out)
	}
	if _, err := os.Stat(filepath.Join(taskDir, "f.txt")); err != nil {
		t.Fatalf("the worker's file is not in the panel's task directory: %v", err)
	}
	// An empty scope allows nothing: IMDS and an arbitrary public host are refused.
	out := run(`curl -s -m 6 -o /dev/null -w 'imds=%{http_code}\n' http://169.254.169.254/ ; curl -s -m 6 -o /dev/null -w 'pub=%{http_code}\n' http://1.1.1.1/ ; true`)
	if strings.Contains(out, "imds=200") || strings.Contains(out, "pub=200") {
		t.Fatalf("off-scope egress was not denied: %q", out)
	}
}
