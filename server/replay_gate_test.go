package server

import (
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/traffic"
)

// Uses the same approval fixture as custom HTTP. It is database-backed like the
// real gate, and follows the package's normal skipWithoutDSN convention.
func TestTrafficReplayTargetGateDeniedThenApproved(t *testing.T) {
	g := newGateServer(t)
	on := true
	task := g.newTask(t, db.TaskCreateOptions{TargetGate: &on})
	store, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	g.m.traffic = store
	t.Cleanup(func() {
		_ = store.Close()
		g.m.traffic = nil
	})
	srv, hits, host, port := countingServer(t)
	tool := g.s.trafficReplayTool()
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	ctx := agent.WithRunInfo(gatedCtx(task, 0), agent.RunInfo{TaskID: taskID})
	input := execJSON(t, map[string]any{"actor": "alice", "session": "s", "url": srv.URL})
	call := func() (string, bool) {
		res, callErr := tool.Call(ctx, input, nil)
		if callErr != nil {
			t.Fatal(callErr)
		}
		return res.Flatten(), res.IsError
	}
	approveTarget(t, g, task, tool, call, host+":"+port)
	if hits.Load() != 0 {
		t.Fatal("unapproved replay reached the origin")
	}
	out, isErr := call()
	if isErr || !strings.Contains(out, `"exchange_id"`) || strings.Contains(out, "probe-reached") || hits.Load() != 1 {
		t.Fatalf("approved replay: error=%v out=%q hits=%d", isErr, out, hits.Load())
	}
}
