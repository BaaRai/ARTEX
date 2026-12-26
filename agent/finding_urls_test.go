package agent

import (
	"encoding/json"
	"fmt"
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

// Pure: compact findings cap affected_urls and keep the total count; the full
// list stays in the node payload read by node_detail.
func TestCompactFindingCapsAffectedURLs(t *testing.T) {
	total := maxCompactFindingAffectedURLs + 3
	urls := make([]any, 0, total)
	for i := 0; i < total; i++ {
		urls = append(urls, fmt.Sprintf("https://app.example.test/%d", i))
	}
	payload, _ := json.Marshal(map[string]any{"summary": "many urls", "affected_urls": urls})
	m := compactFinding(&db.Node{ID: 9, State: "confirmed", Payload: payload})
	got, _ := m["affected_urls"].([]any)
	if len(got) != maxCompactFindingAffectedURLs {
		t.Fatalf("compact affected_urls len = %d, want %d: %#v", len(got), maxCompactFindingAffectedURLs, got)
	}
	if !slices.Equal(got, urls[:maxCompactFindingAffectedURLs]) {
		t.Fatalf("compact affected_urls = %#v, want first %d in order", got, maxCompactFindingAffectedURLs)
	}
	if m["affected_urls_total"] != total || m["affected_urls_truncated"] != true {
		t.Fatalf("compact truncation metadata = %#v, want total=%d truncated=true", m, total)
	}
	if len(getAffectedURLsFromPayload(t, payload)) != total {
		t.Fatalf("node payload lost full affected_urls list")
	}

	small := []any{"https://app.example.test/a", "https://app.example.test/b"}
	smallPayload, _ := json.Marshal(map[string]any{"summary": "few urls", "affected_urls": small})
	m = compactFinding(&db.Node{ID: 10, State: "confirmed", Payload: smallPayload})
	got, _ = m["affected_urls"].([]any)
	if len(got) != len(small) || m["affected_urls_total"] != len(small) {
		t.Fatalf("small list compacted unexpectedly: %#v", m)
	}
	if _, ok := m["affected_urls_truncated"]; ok {
		t.Fatalf("small list marked truncated: %#v", m)
	}
}

func getAffectedURLsFromPayload(t *testing.T, payload []byte) []any {
	t.Helper()
	var p map[string]any
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	urls, _ := p["affected_urls"].([]any)
	return urls
}
