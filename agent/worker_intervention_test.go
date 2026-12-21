package agent

import (
	"os"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

func TestWorkerSessionIDIsStablePerIntent(t *testing.T) {
	if got := WorkerSessionID(12, 34); got != "exp12-worker-i34" {
		t.Fatalf("session id = %q, want exp12-worker-i34", got)
	}
}

func TestWorkerChatMarkerOnlyMatchesItsNormalUserTurn(t *testing.T) {
	requestID := "worker-message-123"
	messages := []llm.Message{
		{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(workerChatMarker(requestID))}},
		llm.UserText(workerChatMarker("worker-message-other") + "\nother"),
		llm.UserText(workerChatMarker(requestID) + "\nnew intent"),
	}
	if !hasWorkerChatMessage(messages, requestID) {
		t.Fatal("expected the matching user turn to be detected")
	}
	if hasWorkerChatMessage(messages, "worker-message-missing") {
		t.Fatal("unrelated request id matched a Worker user turn")
	}
}

// A retried old instruction batched with fresh input must be dropped member by
// member using the per-entry transcript markers: the fresh instruction is
// delivered, the recorded one is not reissued.
func TestFilterWorkerChatBatchSkipsRecordedMembers(t *testing.T) {
	messages := []llm.Message{
		llm.UserText(workerChatMarker("old-2") + "\ncheck /login"),
	}
	// A retried old instruction batched with fresh input must be dropped member by
	// member using the structured batch payload: the fresh instruction is
	// delivered (even when its body contains literal marker text), and the
	// recorded one is not reissued.
	batch := EncodeWorkerChatBatch([]WorkerChatPart{
		{ID: "fresh-1", Text: "check /admin\n\n" + workerChatMarker("old-2") + "\nquoted"},
		{ID: "old-2", Text: "check /login"},
	})
	fresh, ok := filterWorkerChatBatch(messages, batch)
	if !ok {
		t.Fatal("structured batch layout was not recognized")
	}
	if !strings.Contains(fresh, "check /admin") || !strings.Contains(fresh, `"id":"fresh-1"`) {
		t.Fatalf("fresh member was dropped: %q", fresh)
	}
	if strings.Contains(fresh, "check /login") || strings.Contains(fresh, `"id":"old-2"`) {
		t.Fatalf("already recorded member was re-delivered: %q", fresh)
	}
	// A quoted marker inside another user message's body must not falsely
	// acknowledge a queued request id.
	quotedOnly := []llm.Message{
		llm.UserText(workerChatMarker("req-other") + "\n" + workerChatIntentLabel + "quoted " + workerChatMarker("req-quoted")),
	}
	if hasWorkerChatMessage(quotedOnly, "req-quoted") {
		t.Fatal("quoted marker inside operator body matched as recorded delivery")
	}
	// Literal batch JSON inside a single-message turn must not match as a batch member.
	singleWithBatchText := []llm.Message{
		llm.UserText(workerChatMarker("req-single") + "\n" + workerChatIntentLabel + EncodeWorkerChatBatch([]WorkerChatPart{{ID: "req-spoofed", Text: "example"}})),
	}
	if hasWorkerChatMessage(singleWithBatchText, "req-spoofed") {
		t.Fatal("literal batch JSON inside a single message matched as a batch member")
	}
	// A persisted internal batch turn carrying workerChatBatchIntentLabel DOES match its members.
	batchTurn := []llm.Message{
		llm.UserText(workerChatMarker("batch-1") + "\n" + workerChatBatchIntentLabel + EncodeWorkerChatBatch([]WorkerChatPart{{ID: "req-real", Text: "do work"}})),
	}
	if !hasWorkerChatMessage(batchTurn, "req-real") {
		t.Fatal("expected internal batch turn member to be detected")
	}

	// When every member is already recorded, nothing is left to deliver.
	allRecorded := []llm.Message{
		llm.UserText(workerChatMarker("fresh-1") + "\ncheck /admin"),
		llm.UserText(workerChatMarker("old-2") + "\ncheck /login"),
	}
	if left, ok := filterWorkerChatBatch(allRecorded, batch); !ok || left != "" {
		t.Fatalf("all-recorded batch left %q ok=%v, want empty", left, ok)
	}

	// A plain single message (or any non-batch text) is left untouched.
	if got, ok := filterWorkerChatBatch(messages, "plain instruction"); ok || got != "plain instruction" {
		t.Fatalf("plain message changed: %q ok=%v", got, ok)
	}
}

// The acknowledgement check must read the durable transcript, not the in-memory
// session, so a crash before the user turn was recorded leaves the queue intact.
func TestRecordedChatRequestIDsUsesDurableTranscript(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	w := NewWorker(nil, "test-model", t.TempDir(), store, 0, 1)
	writer := store.NewWriter(WorkerSessionID(12, 34), "")
	writer.RecordMessage(llm.UserText(workerChatMarker("req-1")+"\ncheck /admin"), llm.Usage{})
	if err := writer.Err(); err != nil {
		t.Fatal(err)
	}
	got, err := w.RecordedChatRequestIDs(12, 34, []string{"req-1", "req-2"})
	if err != nil || len(got) != 1 || got[0] != "req-1" {
		t.Fatalf("recorded = %v err=%v, want only req-1", got, err)
	}
	// No transcript store means nothing can be durably acknowledged.
	if got, err := NewWorker(nil, "test-model", t.TempDir(), nil, 0, 1).RecordedChatRequestIDs(12, 34, []string{"req-1"}); err != nil || len(got) != 0 {
		t.Fatalf("no-transcript worker recorded %v err=%v", got, err)
	}
	// An unreadable transcript is an error, so the caller leaves the queue
	// pending instead of guessing that the input was recorded.
	if err := os.WriteFile(store.MainPath(WorkerSessionID(12, 35)), []byte("{not json\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := w.RecordedChatRequestIDs(12, 35, []string{"req-1"}); err == nil {
		t.Fatal("corrupt transcript should fail the acknowledgement check")
	}
}
