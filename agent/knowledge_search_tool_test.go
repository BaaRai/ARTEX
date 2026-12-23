package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestKnowledgeSearchToolReadOnlyAndUnavailable(t *testing.T) {
	tool := NewToolSet(nil, "worker").knowledgeSearch()
	if !tool.IsReadOnly(nil) {
		t.Fatal("knowledge_search must be read-only")
	}
	res, err := tool.Call(t.Context(), json.RawMessage(`{"query":"CVE-2025-12345"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "knowledge search store is unavailable") {
		t.Fatalf("result = %q, error=%v", res.Flatten(), res.IsError)
	}
}

func TestKnowledgeSearchToolBoundsInput(t *testing.T) {
	tool := NewToolSet(nil, "worker").knowledgeSearch()
	res, err := tool.Call(t.Context(), json.RawMessage(`{"query":""}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "query is required") {
		t.Fatalf("result = %q, error=%v", res.Flatten(), res.IsError)
	}
}
