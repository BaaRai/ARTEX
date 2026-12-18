package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestMergeQueuedIntentMessages(t *testing.T) {
	msg, agentMsg, requestID := mergeQueuedIntentMessages([]db.IntentMessage{
		{RequestID: "req-1", Message: "first question"},
		{RequestID: "req-2", Message: "second question", AgentMessage: "resolved refs"},
	}, "fallback-id", "fallback message", "fallback agent")
	if msg != "first question\n\nsecond question" {
		t.Fatalf("message = %q", msg)
	}
	if agentMsg != "resolved refs" {
		t.Fatalf("agent message = %q", agentMsg)
	}
	if requestID != "req-2" {
		t.Fatalf("request id = %q", requestID)
	}
	// An empty queue keeps the direct caller's input.
	if msg, agentMsg, requestID := mergeQueuedIntentMessages(nil, "id", "direct", "direct-agent"); msg != "direct" || agentMsg != "direct-agent" || requestID != "id" {
		t.Fatalf("empty queue changed the input: %q %q %q", msg, agentMsg, requestID)
	}
}

// When the run cannot start (no runnable Worker), a queued operator message
// must stay queued instead of being consumed and lost (E5).
func TestReplayQueuedIntentMessagesKeepsQueueWhenRunCannotStart(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("queued operator message", "replay guard", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	iid, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "needs the otp"}, 1, "paused", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.QueueIntentMessage(iid, db.IntentMessage{RequestID: "req-keep", Message: "the OTP is 123456"}); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, func(*Task) bool { return false })
	s.replayQueuedIntentMessages(task)

	pending, err := task.Store.PendingIntentMessages(iid)
	if err != nil || len(pending) != 1 || pending[0].RequestID != "req-keep" {
		t.Fatalf("queued message was lost when the run could not start: %+v err=%v", pending, err)
	}
}
