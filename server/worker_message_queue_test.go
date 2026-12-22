package server

import (
	"os"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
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

// The acknowledgement is what makes delivery durable: only messages whose
// transcript markers are on disk leave the queue. A message recorded by an
// earlier run is acknowledged too (its input was delivered), while an
// unrecorded one stays for the repaired rerun.
func TestAckRecordedIntentMessagesUsesDurableTranscript(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("ack recorded operator messages", "ack guard", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	iid, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "ack the queue"}, 1, "paused", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"req-recorded", "req-pending"} {
		if err := task.Store.QueueIntentMessage(iid, db.IntentMessage{RequestID: id, Message: "instruction " + id}); err != nil {
			t.Fatal(err)
		}
	}
	token, err := task.Store.ClaimPausedIntentToken(iid)
	if err != nil || token == "" {
		t.Fatalf("claim paused intent: token=%q err=%v", token, err)
	}
	tx := transcript.NewStore(t.TempDir())
	writer := tx.NewWriter(agent.WorkerSessionID(task.Store.ID(), iid), "")
	writer.RecordMessage(llm.UserText("<!-- ARTEX_WORKER_CHAT:req-recorded -->\ninstruction req-recorded"), llm.Usage{})
	if err := writer.Err(); err != nil {
		t.Fatal(err)
	}
	worker := agent.NewWorker(nil, "test-model", t.TempDir(), tx, 0, 1)
	pending, err := task.Store.PendingIntentMessages(iid)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending = %+v err=%v", pending, err)
	}
	s.engine.ackRecordedIntentMessages(task, worker, iid, token, pending)
	rest, err := task.Store.PendingIntentMessages(iid)
	if err != nil || len(rest) != 1 || rest[0].RequestID != "req-pending" {
		t.Fatalf("ack removed unrecorded input: %+v err=%v", rest, err)
	}
}

// A transcript that cannot be read is not proof of delivery: the queue stays
// pending so the next run redelivers (the marker suppresses a duplicate turn).
func TestAckRecordedIntentMessagesKeepsQueueOnUnreadableTranscript(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()
	task, err := m.CreateTask("ack unreadable transcript", "ack guard", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	iid, err := task.Store.AddNode(db.KindIntent, map[string]any{"summary": "keep the queue"}, 1, "paused", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.QueueIntentMessage(iid, db.IntentMessage{RequestID: "req-corrupt", Message: "deliver me later"}); err != nil {
		t.Fatal(err)
	}
	token, err := task.Store.ClaimPausedIntentToken(iid)
	if err != nil || token == "" {
		t.Fatalf("claim paused intent: token=%q err=%v", token, err)
	}
	tx := transcript.NewStore(t.TempDir())
	if err := os.WriteFile(tx.MainPath(agent.WorkerSessionID(task.Store.ID(), iid)), []byte("{not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	worker := agent.NewWorker(nil, "test-model", t.TempDir(), tx, 0, 1)
	pending, err := task.Store.PendingIntentMessages(iid)
	if err != nil || len(pending) != 1 {
		t.Fatalf("pending = %+v err=%v", pending, err)
	}
	s.engine.ackRecordedIntentMessages(task, worker, iid, token, pending)
	if rest, err := task.Store.PendingIntentMessages(iid); err != nil || len(rest) != 1 || rest[0].RequestID != "req-corrupt" {
		t.Fatalf("ack dropped input after an unreadable transcript: %+v err=%v", rest, err)
	}
}
