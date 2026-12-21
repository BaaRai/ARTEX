package db

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestMergeIntentPayload(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("merge intent payload", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	id, err := es.AddNode(KindIntent, map[string]any{"summary": "probe the upload endpoint"}, 1, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := es.MergeIntentPayload(id, map[string]any{
		"write_counts": map[string]any{"facts": 2, "assets": 1, "findings": 0, "total": 3},
	}); err != nil {
		t.Fatal(err)
	}
	n, err := es.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("get node: %v", err)
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if p["summary"] != "probe the upload endpoint" {
		t.Fatalf("merge dropped the existing payload: %+v", p)
	}
	wc, _ := p["write_counts"].(map[string]any)
	if wc["total"] != float64(3) || wc["facts"] != float64(2) {
		t.Fatalf("write_counts not merged: %+v", p)
	}
}

func TestIntentMessageQueue(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("intent message queue", "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM exploration_nodes WHERE exploration_id=$1`, expID)
		_, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	es := d.Exploration(expID)
	id, err := es.AddNode(KindIntent, map[string]any{"summary": "needs operator input"}, 1, "paused", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	first := IntentMessage{RequestID: "req-1", Message: "what is the OTP?", AgentMessage: "agent text"}
	if err := es.QueueIntentMessage(id, first); err != nil {
		t.Fatal(err)
	}
	// The request id is the idempotency token: a retry does not duplicate.
	if err := es.QueueIntentMessage(id, first); err != nil {
		t.Fatal(err)
	}
	if err := es.QueueIntentMessage(id, IntentMessage{RequestID: "req-2", Message: "second message"}); err != nil {
		t.Fatal(err)
	}
	pending, err := es.PendingIntentMessages(id)
	if err != nil || len(pending) != 2 || pending[0].RequestID != "req-1" || pending[1].Message != "second message" {
		t.Fatalf("pending = %+v err=%v", pending, err)
	}
	token, err := es.ClaimPausedIntentToken(id)
	if err != nil || token == "" {
		t.Fatalf("claim paused intent: token=%q err=%v", token, err)
	}
	// Reading the queue is not a delivery: only an acknowledgement from the
	// claim owner removes a message, and it removes only the named ids.
	if err := es.AckIntentMessages(id, "not-the-owner", []string{"req-1"}); !errors.Is(err, ErrIntentClaimLost) {
		t.Fatalf("foreign acknowledgement err=%v, want ErrIntentClaimLost", err)
	}
	if err := es.AckIntentMessages(id, token, []string{"req-1"}); err != nil {
		t.Fatalf("ack req-1: %v", err)
	}
	if rest, err := es.PendingIntentMessages(id); err != nil || len(rest) != 1 || rest[0].RequestID != "req-2" {
		t.Fatalf("ack removed the wrong messages: %+v err=%v", rest, err)
	}
	// A second acknowledgement is a no-op for the remaining queue.
	if err := es.AckIntentMessages(id, token, []string{"req-1"}); err != nil {
		t.Fatalf("repeat ack: %v", err)
	}
	if err := es.AckIntentMessages(id, token, []string{"req-2"}); err != nil {
		t.Fatalf("ack req-2: %v", err)
	}
	if rest, err := es.PendingIntentMessages(id); err != nil || len(rest) != 0 {
		t.Fatalf("queue not cleared: %+v err=%v", rest, err)
	}
}
