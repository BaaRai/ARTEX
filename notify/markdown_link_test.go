package notify

import (
	"strings"
	"testing"
)

// The notification settings allow summaries of up to 4000 characters or no
// limit at all, while WeCom takes 4096 bytes. The link must survive the cut.
func TestMarkdownTruncationKeepsLinks(t *testing.T) {
	const url = "https://artex.example/function/findings/detail?id=42"
	for name, summary := range map[string]string{
		"ascii": strings.Repeat("a", 5000),
		"cjk":   strings.Repeat("漏", 1500),
	} {
		t.Run(name, func(t *testing.T) {
			m := Message{
				Limits: &Limits{SummaryRunes: 0, AssetsShown: 3},
				Items:  []Item{{Severity: "high", Name: "SQL injection", Summary: summary, DetailURL: url}},
			}
			got, kept := markdownBody(m, weComMarkdownLimit)
			if kept != 1 {
				t.Fatalf("kept = %d, want 1", kept)
			}
			if len(got) > weComMarkdownLimit {
				t.Fatalf("body is %d bytes, limit %d", len(got), weComMarkdownLimit)
			}
			if !strings.HasSuffix(got, "\n[View details]("+url+")\n") {
				t.Fatalf("detail link lost, body ends with %q", got[max(0, len(got)-80):])
			}
		})
	}
}
