package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// A retried (already recorded) request id at the end of a batch must not become
// the batch marker: the Worker would then suppress the fresh instructions
// merged before it.
func TestMergePendingIntoRunBatchMarker(t *testing.T) {
	pending := []db.IntentMessage{
		{RequestID: "fresh-1", AgentMessage: "check /admin"},
		{RequestID: "old-2", AgentMessage: "check /login"},
	}
	id, msg, isBatch := mergePendingIntoRun(pending, "", "")
	if !isBatch {
		t.Fatal("expected merged multi-message run to set isBatch=true")
	}
	if id == "old-2" {
		t.Fatal("batch marker is the last (possibly recorded) request id")
	}
	if !strings.HasPrefix(id, "batch-") {
		t.Fatalf("batch marker = %q, want a batch identity", id)
	}
	if !strings.Contains(msg, "fresh-1") || !strings.Contains(msg, "old-2") {
		t.Fatalf("message markers missing: %q", msg)
	}
	if want := agent.EncodeWorkerChatBatch([]agent.WorkerChatPart{
		{ID: "fresh-1", Text: "check /admin"},
		{ID: "old-2", Text: "check /login"},
	}); msg != want {
		t.Fatalf("batched message = %q, want structured batch %q", msg, want)
	}
	if again, _, againBatch := mergePendingIntoRun(pending, "", ""); again != id || !againBatch {
		t.Fatalf("same batch got different markers: %q vs %q", id, again)
	}
	// A single message keeps its own id, so a retry is still recognized.
	if got, _, singleBatch := mergePendingIntoRun(pending[:1], "", ""); got != "fresh-1" || singleBatch {
		t.Fatalf("single message marker = %q, want its request id", got)
	}
}
