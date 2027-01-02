package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFeishuLongURLSignedCardDropsButtonBeforeEmptyingText(t *testing.T) {
	// Full fixed envelope (signing + chrome + button) exceeds
	// feishuMaxCardBytes-markdownReservedBytes, while the button alone does not.
	// With real body text pushing the full card over 16000 bytes, the button must
	// be dropped instead of truncating the finding name down to empty / "*".
	m := Message{
		Items: []Item{
			{
				Severity:  "HIGH",
				Name:      "Finding title must remain intact",
				Summary:   strings.Repeat("Detailed evidence summary. ", 20),
				DetailURL: "https://example.invalid/" + strings.Repeat("a", 15430),
			},
		},
		Limits: &Limits{},
	}
	card, kept := feishuCard(m)
	if kept != 1 {
		t.Fatalf("expected kept=1, got %d", kept)
	}
	body, err := json.Marshal(card)
	if err != nil {
		t.Fatal(err)
	}
	if feishuEnvelopeBytes+len(body) > feishuMaxCardBytes {
		t.Fatalf("card exceeded limit: %d > %d", feishuEnvelopeBytes+len(body), feishuMaxCardBytes)
	}
	elems, _ := card["elements"].([]any)
	for _, e := range elems {
		if mm, ok := e.(map[string]any); ok && mm["tag"] == "action" {
			t.Fatalf("expected oversized action button to be dropped to preserve text budget")
		}
	}
	if len(elems) == 0 {
		t.Fatalf("expected markdown div element")
	}
	div, _ := elems[0].(map[string]any)
	txtObj, _ := div["text"].(map[string]any)
	content, _ := txtObj["content"].(string)
	if !strings.Contains(content, "Finding title must remain intact") {
		t.Fatalf("expected item title to remain intact after dropping button, got %q", content)
	}
}

func TestFeishuSingleSignedCardWithLongTitleAndURLPreservesBody(t *testing.T) {
	var delivered []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		delivered, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"code":0}`))
	}))
	defer srv.Close()

	summary := "Evidence summary must survive"
	m := Message{
		Items: []Item{
			{
				Severity:  "HIGH",
				Name:      strings.Repeat("T", 450),
				Summary:   summary,
				DetailURL: "https://example.invalid/" + strings.Repeat("u", 15050),
			},
		},
		Limits: &Limits{},
	}
	cfg := map[string]any{"webhook": srv.URL, "secret": "test-secret"}
	kept, err := (feishuChannel{}).Send(context.Background(), cfg, m)
	if err != nil {
		t.Fatalf("Send failed: %v", err)
	}
	if kept != 1 {
		t.Fatalf("expected kept=1, got %d", kept)
	}
	if len(delivered) == 0 || len(delivered) > feishuMaxCardBytes {
		t.Fatalf("delivered payload len=%d outside (0, %d]", len(delivered), feishuMaxCardBytes)
	}
	var payload struct {
		Card struct {
			Elements []map[string]any `json:"elements"`
		} `json:"card"`
	}
	if err := json.Unmarshal(delivered, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	if len(payload.Card.Elements) == 0 {
		t.Fatalf("expected non-empty elements")
	}
	textMap, _ := payload.Card.Elements[0]["text"].(map[string]any)
	content, _ := textMap["content"].(string)
	if content == "" || !strings.Contains(content, summary) {
		t.Fatalf("expected delivered body to contain summary %q, got %q (payload=%d bytes)", summary, content, len(delivered))
	}
}
