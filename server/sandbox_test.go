package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"

	actool "github.com/mkilijanek/Norma/tool"
	"github.com/mkilijanek/artex/agent"
	"github.com/mkilijanek/artex/sandbox"
)

type stubSandboxClient struct {
	mu       sync.Mutex
	health   sandbox.HealthResponse
	healthEr error
	execResp sandbox.ExecResponse
	execErr  error
	execFn   func(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error)
	execs    []sandbox.ExecRequest
	kills    []string
	deletes  []string
}

func (c *stubSandboxClient) Health(context.Context) (sandbox.HealthResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.health, c.healthEr
}
func (c *stubSandboxClient) Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	c.mu.Lock()
	c.execs = append(c.execs, req)
	fn := c.execFn
	resp, err := c.execResp, c.execErr
	c.mu.Unlock()
	if fn != nil {
		return fn(ctx, taskID, req)
	}
	return resp, err
}
func (c *stubSandboxClient) Kill(_ context.Context, taskID string) (sandbox.KillResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.kills = append(c.kills, taskID)
	return sandbox.KillResponse{Killed: true}, nil
}
func (c *stubSandboxClient) Delete(_ context.Context, taskID string) (sandbox.DeleteResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deletes = append(c.deletes, taskID)
	return sandbox.DeleteResponse{Deleted: true}, nil
}

func TestSandboxRequiredRoutesBashAndPausesWhenRunnerDown(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	stub := &stubSandboxClient{
		health:   sandbox.HealthResponse{OK: true, Docker: true},
		execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "uid=10001(exec)\n"},
	}
	var pausedTask string
	agent.SetSandboxExecutor(&agent.SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: stub,
		OnUnavailable: func(taskID string, _ error) {
			pausedTask = taskID
		},
	})

	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:       "77",
		TaskDir:      "/app/data/tasks/77",
		ScopeDomains: []string{"example.test"},
	})
	resp, err := agent.ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "/app/data/tasks/77/i1", 30000, []string{"FOO=bar", "ARTEX_SECRET_KEY=leaked"})
	if err != nil || !strings.Contains(resp.Stdout, "10001") {
		t.Fatalf("ExecInSandbox = %+v err=%v", resp, err)
	}
	if len(stub.execs) != 1 || stub.execs[0].Workdir != "/workspace/i1" {
		t.Fatalf("unexpected runner request: %+v", stub.execs)
	}
	if _, leaked := stub.execs[0].Env["ARTEX_SECRET_KEY"]; leaked {
		t.Fatalf("ARTEX_SECRET_KEY leaked into runner env: %+v", stub.execs[0].Env)
	}

	// Simulate runner down -> must fail closed and trigger pause callback (no local fallback).
	stub.execErr = sandbox.ErrRunnerUnavailable
	if _, err := agent.ExecInSandbox(ctx, []string{"bash", "-c", "id"}, "", 30000, nil); !errors.Is(err, sandbox.ErrRunnerUnavailable) {
		t.Fatalf("expected ErrRunnerUnavailable, got %v", err)
	}
	if pausedTask != "77" {
		t.Fatalf("pausedTask = %q, want 77", pausedTask)
	}
}

func TestSandboxRequiredRefusesTaskStartWhenRunnerDown(t *testing.T) {
	stub := &stubSandboxClient{healthEr: sandbox.ErrRunnerUnavailable}
	// Engine.Run must refuse to start a task while the runner is unavailable and leave it paused.
	run := &Engine{}
	run.SetSandbox(stub, sandbox.ModeRequired, "/app/data")
	run.Run(context.Background(), &Task{ID: "90"})
	if p, _ := run.paused.Load("90"); p != true {
		t.Fatal("Engine.Run started a task although the runner was unavailable")
	}

	// Also verify Engine.Pause calls runner.Kill.
	e := NewEngine(nil)
	e.SetSandbox(stub, sandbox.ModeRequired, "/app/data")
	e.Pause("88", agent.AbortPausedByUser)
	if len(stub.kills) != 1 || stub.kills[0] != "88" {
		t.Fatalf("Engine.Pause did not call runner.Kill: %+v", stub.kills)
	}

	// Verify ModeFromEnv defaults to required.
	t.Setenv(sandbox.EnvSandboxMode, "")
	if m, err := sandbox.ModeFromEnv(); err != nil || m != sandbox.ModeRequired {
		t.Fatalf("ModeFromEnv() = %q %v, want required", m, err)
	}
	t.Setenv(sandbox.EnvSandboxMode, "bogus")
	if _, err := sandbox.ModeFromEnv(); err == nil {
		t.Fatal("ModeFromEnv accepted invalid mode")
	}
}

func TestSandboxOffLogsLoudBanner(t *testing.T) {
	out := captureLog(t, func() {
		LogSandboxOffBanner()
	})
	for _, want := range []string{"SANDBOX IS OFF", "ARTEX_SANDBOX=off", "DEGRADED MODE"} {
		if !strings.Contains(out, want) {
			t.Errorf("LogSandboxOffBanner missing %q:\n%s", want, out)
		}
	}
}

func TestSandboxCustomCommandRoutesThroughRunner(t *testing.T) {
	prev := agent.CurrentSandboxExecutor()
	t.Cleanup(func() { agent.SetSandboxExecutor(prev) })

	stub := &stubSandboxClient{
		execResp: sandbox.ExecResponse{ExitCode: 0, Stdout: "sandboxed-custom-cmd"},
	}
	agent.SetSandboxExecutor(&agent.SandboxExecutor{Mode: sandbox.ModeRequired, Runner: stub})

	s := &Server{sandboxMode: sandbox.ModeRequired, sandboxClient: stub}
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:  "99",
		TaskDir: "/app/data/tasks/99",
	})
	spec, _ := json.Marshal(commandExec{Command: "echo {{arg}}"})
	res, err := s.runCommandTool(ctx, spec, map[string]any{"arg": "hi"}, &actool.ToolContext{WorkingDir: "/app/data/tasks/99"})
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "sandboxed-custom-cmd") {
		t.Fatalf("runCommandTool = %+v err=%v", res, err)
	}
	if len(stub.execs) != 1 || stub.execs[0].Argv[0] != "bash" {
		t.Fatalf("custom command did not route through runner: %+v", stub.execs)
	}
}

func captureLog(t *testing.T, fn func()) string {
	t.Helper()
	var buf bytes.Buffer
	prev, flags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	log.SetFlags(0)
	defer func() { log.SetOutput(prev); log.SetFlags(flags) }()
	fn()
	return buf.String()
}

// Script tools would run on the panel, outside the task's container: refused in required mode.
func TestSandboxRefusesScriptTool(t *testing.T) {
	withSandboxRequired(t)
	res, err := (&Server{}).runScriptTool(context.Background(), "k", json.RawMessage(`{"code":"print(1)"}`), map[string]any{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "ARTEX_SANDBOX=required") {
		t.Fatalf("script tool result = %q, want the sandbox refusal", res.Flatten())
	}
}

// Pausing a task kills its sandbox containers; a sandbox-off engine never calls the runner.
func TestSandboxEngineKillsContainersOnPause(t *testing.T) {
	stub := &stubSandboxClient{}
	e := &Engine{}
	e.SetSandbox(stub, sandbox.ModeRequired, t.TempDir())
	e.Pause("77", agent.AbortPausedByOrchestrator)
	if len(stub.kills) != 1 || stub.kills[0] != "77" {
		t.Fatalf("kills = %v, want [77]", stub.kills)
	}
	off := &stubSandboxClient{}
	e2 := &Engine{}
	e2.SetSandbox(off, sandbox.ModeOff, t.TempDir())
	e2.Pause("78", agent.AbortPausedByOrchestrator)
	if len(off.kills) != 0 {
		t.Fatalf("sandbox=off engine called the runner: %v", off.kills)
	}
}
