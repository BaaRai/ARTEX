package agent

import (
	"slices"
	"strings"
	"testing"
)

// A scan that runs off-box (an MCP tool response) has no file in the sandbox,
// so ingest_scan_output must accept the output inline. This guards the contract:
// content is offered, and only format is required.
func TestIngestScanOutputAcceptsInlineContent(t *testing.T) {
	var ts ToolSet
	tool := ts.ingestScanOutput()

	schema := tool.InputSchema()
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema properties has type %T", schema["properties"])
	}
	if _, ok := props["content"]; !ok {
		t.Fatal("content property missing: a remote scan result cannot be ingested without a sandbox file")
	}
	if _, ok := props["path"]; !ok {
		t.Fatal("path property missing: local file ingestion must keep working")
	}
	req, _ := schema["required"].([]string)
	if !slices.Equal(req, []string{"format"}) {
		t.Fatalf("required = %v, want [format] so path and content are alternatives", req)
	}
	if d := tool.Description(); !strings.Contains(d, "content") {
		t.Fatal("description does not mention content")
	}
}
