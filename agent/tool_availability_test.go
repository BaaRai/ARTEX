package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func resetToolAvailability(taskIDs ...string) {
	toolAvailabilityCache.Lock()
	defer toolAvailabilityCache.Unlock()
	toolAvailabilityCache.localOK = false
	toolAvailabilityCache.local = ""
	for _, id := range taskIDs {
		delete(toolAvailabilityCache.sandbox, id)
	}
}

func fakeToolPATH(t *testing.T, names ...string) {
	t.Helper()
	dir := t.TempDir()
	for _, name := range names {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
}

func TestRenderToolAvailability(t *testing.T) {
	if got := renderToolAvailability(map[string]bool{}); got != "" {
		t.Fatalf("empty environment = %q, want empty", got)
	}
	if got := renderToolAvailability(map[string]bool{"not-a-tool": true}); got != "" {
		t.Fatalf("unknown tool = %q, want empty", got)
	}
	present := map[string]bool{"nmap": true, "httpx": true, "ffuf": true, "sqlmap": false}
	got := renderToolAvailability(present)
	for _, want := range []string{
		toolAvailabilityHeader,
		"Installed here: nmap, httpx, ffuf.",
		"gobuster (use ffuf)",
		"masscan (use nmap)",
		"nikto (use httpx)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "wpscan (use") {
		t.Errorf("suggested an absent substitute in:\n%s", got)
	}
	for _, unwanted := range []string{"nmap (use", "ffuf (use", "httpx (use", "subfinder (use", "hydra (use"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("unexpected reverse substitute %q in:\n%s", unwanted, got)
		}
	}
	if again := renderToolAvailability(present); again != got {
		t.Errorf("render is not deterministic:\n%q\nvs\n%q", got, again)
	}
}

func TestToolAvailabilitySandboxProbe(t *testing.T) {
	const taskA, taskB = "tool-avail-task-a", "tool-avail-task-b"
	t.Cleanup(func() { resetToolAvailability(taskA, taskB) })
	// The panel's PATH has recognized tools; the block must reflect only what
	// the runner reports for the task container.
	fakeToolPATH(t, "nmap", "httpx")
	runner := &fakeShellRunner{fn: func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{Stdout: "ffuf\nnot-a-tool\n"}, nil
	}}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })
	ctxA := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskA})

	block := toolAvailabilityBlock(ctxA)
	for _, want := range []string{
		toolAvailabilityHeader,
		"Installed here: ffuf.",
		"gobuster (use ffuf)",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("missing %q in:\n%s", want, block)
		}
	}
	installedLine := ""
	if i := strings.Index(block, "Installed here: "); i >= 0 {
		if j := strings.Index(block[i:], ".\n"); j >= 0 {
			installedLine = block[i : i+j]
		}
	}
	if installedLine != "Installed here: ffuf" {
		t.Errorf("installed line = %q, want only ffuf (panel PATH tools must not leak):\n%s", installedLine, block)
	}
	for _, unwanted := range []string{"nmap (use", "nikto (use", "masscan (use nmap)"} {
		if strings.Contains(block, unwanted) {
			t.Errorf("panel PATH tool leaked via %q in:\n%s", unwanted, block)
		}
	}
	if strings.Contains(block, "not-a-tool") {
		t.Errorf("unknown runner line leaked into:\n%s", block)
	}
	calls := runner.recorded()
	if len(calls) != 1 {
		t.Fatalf("runner got %d probe(s), want 1", len(calls))
	}
	req := calls[0]
	if len(req.Argv) != 3 || req.Argv[0] != "sh" || req.Argv[1] != "-c" ||
		!strings.Contains(req.Argv[2], "command -v") || !strings.Contains(req.Argv[2], "nmap") {
		t.Fatalf("probe argv = %q", req.Argv)
	}
	if req.Workdir != "/workspace" {
		t.Fatalf("probe workdir = %q, want /workspace", req.Workdir)
	}

	if again := toolAvailabilityBlock(WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskA})); again != block {
		t.Fatalf("cached block changed:\n%q\nvs\n%q", again, block)
	}
	if got := len(runner.recorded()); got != 1 {
		t.Fatalf("runner got %d probe(s) after a cached worker start, want 1", got)
	}
	_ = toolAvailabilityBlock(WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskB}))
	if got := len(runner.recorded()); got != 2 {
		t.Fatalf("runner got %d probe(s) across two tasks, want 2", got)
	}
}

func TestToolAvailabilityProbeFailureNotCached(t *testing.T) {
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	for _, tc := range []struct {
		name string
		resp sandbox.ExecResponse
		err  error
	}{
		{"runner error", sandbox.ExecResponse{}, errors.New("runner unavailable")},
		{"nonzero exit", sandbox.ExecResponse{ExitCode: 1}, nil},
		{"timeout", sandbox.ExecResponse{TimedOut: true}, nil},
	} {
		taskID := "tool-avail-fail-" + strings.ReplaceAll(tc.name, " ", "-")
		t.Cleanup(func() { resetToolAvailability(taskID) })
		t.Run(tc.name, func(t *testing.T) {
			runner.fn = func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
				return tc.resp, tc.err
			}
			ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskID})
			before := len(runner.recorded())
			if got := toolAvailabilityBlock(ctx); got != "" {
				t.Fatalf("failed probe = %q, want empty", got)
			}
			_ = toolAvailabilityBlock(ctx)
			if got := len(runner.recorded()) - before; got != 2 {
				t.Fatalf("runner got %d probe(s) across two failed starts, want 2", got)
			}
		})
	}

	const noToolsTask, retryTask = "tool-avail-no-tools", "tool-avail-retry"
	t.Cleanup(func() { resetToolAvailability(noToolsTask, retryTask) })
	noToolsCtx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: noToolsTask})
	runner.fn = func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{Stdout: "not-a-tool\n"}, nil
	}
	if got := toolAvailabilityBlock(noToolsCtx); got != "" {
		t.Fatalf("no recognized tools = %q, want empty", got)
	}
	before := len(runner.recorded())
	_ = toolAvailabilityBlock(noToolsCtx)
	if got := len(runner.recorded()) - before; got != 0 {
		t.Fatalf("successful empty probe ran %d extra probe(s), want 0", got)
	}

	retryCtx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: retryTask})
	fail := true
	runner.fn = func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		if fail {
			return sandbox.ExecResponse{}, errors.New("runner temporarily unavailable")
		}
		return sandbox.ExecResponse{Stdout: "nmap\n"}, nil
	}
	if got := toolAvailabilityBlock(retryCtx); got != "" {
		t.Fatalf("failed first probe = %q, want empty", got)
	}
	fail = false
	before = len(runner.recorded())
	if got := toolAvailabilityBlock(retryCtx); !strings.Contains(got, "Installed here: nmap.") {
		t.Fatalf("retry block = %q, want nmap", got)
	}
	if got := len(runner.recorded()) - before; got != 1 {
		t.Fatalf("retry ran %d probe(s), want 1", got)
	}
	_ = toolAvailabilityBlock(retryCtx)
	if got := len(runner.recorded()) - before; got != 1 {
		t.Fatalf("successful retry was not cached: %d probe(s)", got)
	}
}

func TestToolAvailabilityLocalMode(t *testing.T) {
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeOff})
	t.Cleanup(func() { SetSandboxExecutor(nil); resetToolAvailability() })
	resetToolAvailability()
	fakeToolPATH(t, "nmap")
	first := toolAvailabilityBlock(context.Background())
	if !strings.Contains(first, "Installed here: nmap.") || !strings.Contains(first, "masscan (use nmap)") {
		t.Fatalf("local block = %q, want nmap with its substitute", first)
	}
	fakeToolPATH(t, "ffuf")
	if cached := toolAvailabilityBlock(context.Background()); cached != first {
		t.Fatalf("local probe was not cached: %q vs %q", cached, first)
	}
	resetToolAvailability()
	second := toolAvailabilityBlock(context.Background())
	if !strings.Contains(second, "Installed here: ffuf.") {
		t.Fatalf("fresh local probe = %q, want ffuf installed", second)
	}
}

// The probe is advisory and runs while the worker prompt is built, before any
// tool call. A runner-unavailable error must not fire OnUnavailable, which in
// production pauses the task; ExecInSandbox itself still does.
func TestToolAvailabilityProbeDoesNotNotifyUnavailableRunner(t *testing.T) {
	const taskID = "tool-avail-unavailable-runner"
	t.Cleanup(func() { SetSandboxExecutor(nil); resetToolAvailability(taskID) })
	resetToolAvailability(taskID)
	runner := &fakeShellRunner{fn: func(string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
		return sandbox.ExecResponse{}, sandbox.ErrRunnerUnavailable
	}}
	paused := 0
	SetSandboxExecutor(&SandboxExecutor{
		Mode:   sandbox.ModeRequired,
		Runner: runner,
		OnUnavailable: func(string, error) {
			paused++
		},
	})
	ctx := WithSandboxRunInfo(context.Background(), SandboxRunInfo{TaskID: taskID})
	if got := toolAvailabilityBlock(ctx); got != "" {
		t.Fatalf("unavailable runner probe = %q, want empty", got)
	}
	if paused != 0 {
		t.Fatalf("advisory probe paused the task %d time(s)", paused)
	}
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); !errors.Is(err, sandbox.ErrRunnerUnavailable) {
		t.Fatalf("ExecInSandbox error = %v, want ErrRunnerUnavailable", err)
	}
	if paused != 1 {
		t.Fatalf("ExecInSandbox paused the task %d time(s), want 1", paused)
	}
}

// In required sandbox mode a run without a task sandbox context must not fall
// back to the panel's PATH, even when that PATH has recognized tools.
func TestToolAvailabilitySandboxRequiresContext(t *testing.T) {
	runner := &fakeShellRunner{}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil); resetToolAvailability() })
	resetToolAvailability()
	fakeToolPATH(t, "nmap")
	if got := toolAvailabilityBlock(context.Background()); got != "" {
		t.Fatalf("block without sandbox context = %q, want empty", got)
	}
	if got := len(runner.recorded()); got != 0 {
		t.Fatalf("runner got %d probe(s), want 0", got)
	}
}
