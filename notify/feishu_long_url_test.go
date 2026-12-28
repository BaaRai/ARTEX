package notify

import (
	"encoding/json"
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
