package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

type blockingBashRunner struct {
	mu      sync.Mutex
	started chan struct{}
	calls   int
	firstCh chan struct{}
}

func (r *blockingBashRunner) Exec(ctx context.Context, _ string, _ sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	r.mu.Unlock()
	if call == 1 {
		close(r.started)
		<-ctx.Done()
		return sandbox.ExecResponse{}, ctx.Err()
	}
	return sandbox.ExecResponse{Stdout: "worker still alive\n"}, nil
}

func TestBashToolPreemptionCancelsOnlyTheCommandAndReturnsDigest(t *testing.T) {
	t.Setenv(traffic.BashPreemptRepeatEnv, "3")
	runner := &blockingBashRunner{started: make(chan struct{})}
	SetSandboxExecutor(&SandboxExecutor{Mode: sandbox.ModeRequired, Runner: runner})
	t.Cleanup(func() { SetSandboxExecutor(nil) })

	guard := traffic.NewBashLoopGuard()
	baseCtx := context.Background()
	ctx := WithSandboxRunInfo(baseCtx, SandboxRunInfo{TaskID: "77", TaskDir: "/data/tasks/77"})
	ctx = WithBashLoopHooks(ctx, BashLoopHooks{
		Begin: func(taskID string, cancel func()) BashLoopSession {
			call := guard.BeginBashCall(taskID, cancel)
			return BashLoopSession{Finish: call.Finish}
		},
	})
	tool := &sandboxBashTool{}
	input, _ := json.Marshal(map[string]any{"command": "curl -s http://target.test/api/loop"})
	resultCh := make(chan actool.Result, 1)
	go func() {
		res, _ := tool.Call(ctx, input, &actool.ToolContext{WorkingDir: "/data/tasks/77"})
		resultCh <- res
	}()
	select {
	case <-runner.started:
	case <-time.After(5 * time.Second):
		t.Fatal("first Bash call did not start")
	}
	sample := traffic.BashLoopSample{
		TaskID: "77", ExchangeID: "1700000003-0001", Method: "GET", Host: "target.test", Template: "/api/loop",
		Status: 200, ContentType: "application/json",
		Header:     map[string][]string{"Content-Type": {"application/json"}},
		Body:       []byte(`{"ok":true}`),
		DurationMS: 15,
	}
	for i := 0; i < 3; i++ {
		sample.ExchangeID = "170000000" + string(rune('1'+i)) + "-0001"
		guard.ObserveResponse(sample)
	}
	var first actool.Result
	select {
	case first = <-resultCh:
	case <-time.After(5 * time.Second):
		t.Fatal("preempted Bash call did not return")
	}
	text := first.Flatten()
	for _, want := range []string{"ARTEX proxy loop preemption", "GET", "target.test/api/loop", "last exchange_id", "change angle"} {
		if !strings.Contains(text, want) {
			t.Errorf("preempted result missing %q: %s", want, text)
		}
	}
	if ctx.Err() != nil {
		t.Fatalf("worker context was canceled by preemption: %v", ctx.Err())
	}

	second, _ := tool.Call(ctx, input, &actool.ToolContext{WorkingDir: "/data/tasks/77"})
	if second.IsError || !strings.Contains(second.Flatten(), "worker still alive") {
		t.Fatalf("next Bash call did not survive the preemption: %#v %q", second, second.Flatten())
	}
	runner.mu.Lock()
	calls := runner.calls
	runner.mu.Unlock()
	if calls != 2 {
		t.Fatalf("runner calls = %d, want 2", calls)
	}
}
