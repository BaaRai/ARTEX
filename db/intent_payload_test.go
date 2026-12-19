package db

import (
	"encoding/json"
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
	taken, err := es.TakeIntentMessages(id)
	if err != nil || len(taken) != 2 || taken[1].RequestID != "req-2" {
		t.Fatalf("taken = %+v err=%v", taken, err)
	}
	if again, err := es.TakeIntentMessages(id); err != nil || len(again) != 0 {
		t.Fatalf("messages were delivered twice: %+v err=%v", again, err)
	}
	if rest, _ := es.PendingIntentMessages(id); len(rest) != 0 {
		t.Fatalf("queue not cleared: %+v", rest)
	}
}
