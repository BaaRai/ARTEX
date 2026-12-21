package server

import (
	"context"
	"strings"
	"testing"
)

func TestTrafficReplayEvidenceScopeAndConversationRetention(t *testing.T) {
	f := newReplayTestFixture(t)
	srv, _ := observeReplayRequests(t, "task-owned-response")
	out, isErr := f.call(t, replayTaskContext(71), map[string]any{"actor": "alice", "session": "browser", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	id := replayResultID(t, out)
	if !strings.Contains(out, `"evidence_recording":"task"`) {
		t.Fatalf("task replay recording policy = %q", out)
	}
	read := func(taskID int64) (string, bool) {
		tools := f.store.ScopedTools(func(context.Context) []int64 { return []int64{taskID} })
		for _, tool := range tools {
			if tool.Name() != "traffic_get" {
				continue
			}
			res, err := tool.Call(context.Background(), execJSON(t, map[string]any{"id": id}), nil)
			if err != nil {
				t.Fatal(err)
			}
			return res.Flatten(), res.IsError
		}
		t.Fatal("traffic_get not registered")
		return "", false
	}
	if got, failed := read(71); failed || !strings.Contains(got, "task-owned-response") {
		t.Fatalf("owning task cannot read replay: error=%v out=%q", failed, got)
	}
	if got, failed := read(72); !failed || strings.Contains(got, "task-owned-response") {
		t.Fatalf("foreign task read replay: error=%v out=%q", failed, got)
	}
	if ok, err := f.store.ExchangeExistsForTask(context.Background(), 71, id); err != nil || !ok {
		t.Fatalf("finding evidence ownership rejected replay: ok=%v err=%v", ok, err)
	}

	out, isErr = f.call(t, replayConversationContext("private-chat"), map[string]any{"actor": "alice", "session": "browser", "url": srv.URL})
	if isErr {
		t.Fatal(out)
	}
	conversationID := replayResultID(t, out)
	if !strings.HasPrefix(conversationID, "ephemeral-") || !strings.Contains(out, `"evidence_recording":"ephemeral_conversation"`) {
		t.Fatalf("conversation recording policy = %q", out)
	}
	if ok, err := f.store.ExchangeExists(context.Background(), conversationID); err != nil || ok {
		t.Fatalf("conversation replay persisted an unowned exchange: ok=%v err=%v", ok, err)
	}
}
