package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// Pure: report_finding advertises affected_urls as an optional string array.
func TestReportFindingSchemaAffectedURLsOptional(t *testing.T) {
	schema := NewToolSet(nil, "").addFinding().InputSchema()
	props, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]string)
	p, ok := props["affected_urls"].(map[string]any)
	if !ok {
		t.Fatalf("report_finding schema missing affected_urls: %#v", props)
	}
	if p["type"] != "array" {
		t.Fatalf("affected_urls type = %v, want array", p["type"])
	}
	items, _ := p["items"].(map[string]any)
	if items["type"] != "string" {
		t.Fatalf("affected_urls items type = %v, want string", items["type"])
	}
	if desc, _ := p["description"].(string); !strings.HasPrefix(desc, "optional") {
		t.Fatalf("affected_urls description should say optional: %q", desc)
	}
	if slices.Contains(required, "affected_urls") {
		t.Fatalf("affected_urls must not be required: %v", required)
	}
}

// Pure: report_finding passes affected_urls into the recorded input.
func TestReportFindingPassesAffectedURLs(t *testing.T) {
	rec := &capturingInputRecorder{}
	ts := NewToolSet(&db.ExplorationStore{}, "worker-1")
	ts.SetFindingRecorder(rec)
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"vulnclass":"sqli","severity":"high","summary":"urls","evidence":"proof","force_register":true,"affected_urls":["https://app.example.test/login","https://app.example.test/search?q=1"]}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("report_finding failed: err=%v out=%s", err, res.Flatten())
	}
	want := []string{"https://app.example.test/login", "https://app.example.test/search?q=1"}
	if !slices.Equal(rec.got.AffectedURLs, want) {
		t.Fatalf("recorded affected_urls = %#v, want %#v", rec.got.AffectedURLs, want)
	}
}
