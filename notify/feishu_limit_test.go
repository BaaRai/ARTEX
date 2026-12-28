package notify

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestFeishuEscapedCharactersStayWithinBodyLimit(t *testing.T) {
	const feishuBodyLimit = 20000

	xss := limitsItem()
	xss.DetailURL = "https://artex.local/function/findings/detail?id=42"
	// Raw length is ~15 KB (under feishuMaxCardBytes), but encoding/json escapes
	// '<', '>', and '&' as \u003c/\u003e/\u0026 (6x expansion).
	xss.Summary = strings.Repeat("<script>alert(1)&x</script>", 560)
	xss.Assets = []string{"app.example.com"}

	longTitle := limitsItem()
	longTitle.Name = strings.Repeat("<img src=x onerror=y>&", 1500)
	longTitle.Summary = "short"
	longTitle.Assets = []string{"app.example.com"}

	both := limitsItem()
	both.Name = strings.Repeat("<svg/onload=1>&", 1500)
	both.Summary = strings.Repeat("<script>alert(1)&x</script>", 800)
	both.Assets = []string{"app.example.com"}

	cases := []struct {
		name             string
		m                Message
		idx              int
		wantBodyEllipsis bool
		wantHdrEllipsis  bool
	}{
		{
			name:             "single push with HTML-escaped summary",
			m:                Message{Items: []Item{xss}, Limits: &Limits{}},
			idx:              0,
			wantBodyEllipsis: true,
		},
		{
			name:            "single push with HTML-escaped title",
			m:               Message{Items: []Item{longTitle}, Limits: &Limits{}},
			idx:             0,
			wantHdrEllipsis: true,
		},
		{
			name:             "single push with HTML-escaped title and summary",
			m:                Message{Items: []Item{both}, Limits: &Limits{}},
			idx:              0,
			wantBodyEllipsis: true,
			wantHdrEllipsis:  true,
		},
		{
			name: "digest whose first item is HTML-escaped",
			m: Message{
				Batch: true, WindowMinutes: 30, HomeURL: "https://artex.local/function/findings",
				Items:  []Item{longTitle, xss},
				Limits: &Limits{},
			},
			idx:              1,
			wantBodyEllipsis: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var size int
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				size = len(raw)
				_, _ = io.WriteString(w, `{"code":0,"msg":"success"}`)
			}))
			defer srv.Close()

			kept, err := (feishuChannel{}).Send(context.Background(), map[string]any{"webhook": srv.URL, "secret": "SECtest123"}, tc.m)
			if err != nil {
				t.Fatalf("delivery failed: %v", err)
			}
			if kept != 1 {
				t.Fatalf("kept = %d, want 1", kept)
			}
			if size == 0 || size > feishuMaxCardBytes || size > feishuBodyLimit {
				t.Fatalf("request body = %d bytes, want 1..%d (external limit %d)", size, feishuMaxCardBytes, feishuBodyLimit)
			}
			card, _ := feishuCard(tc.m)
			content := feishuContent(t, tc.m, tc.idx)
			if !utf8.ValidString(content) {
				t.Fatalf("element %d content is not valid UTF-8", tc.idx)
			}
			if tc.wantBodyEllipsis && !strings.HasSuffix(content, ellipsis) {
				t.Fatalf("truncated element %d should end with %q, got tail %q", tc.idx, ellipsis, content[max(0, len(content)-12):])
			}
			hdr := card["header"].(map[string]any)["title"].(map[string]any)["content"].(string)
			if !utf8.ValidString(hdr) {
				t.Fatalf("header title is not valid UTF-8")
			}
			if tc.wantHdrEllipsis && !strings.HasSuffix(hdr, ellipsis) {
				t.Fatalf("truncated header title should end with %q, got tail %q", ellipsis, hdr[max(0, len(hdr)-12):])
			}
		})
	}
}

func TestFeishuDropsOversizedLinkButtonAndKeepsEllipsis(t *testing.T) {
	hugeURL := "https://artex.local/detail/" + strings.Repeat("a", feishuMaxCardBytes)
	m := Message{
		Items: []Item{{
			Severity:  "high",
			Name:      "XSS",
			Summary:   "short summary",
			DetailURL: hugeURL,
		}},
		Limits: &Limits{},
	}
	card, kept := feishuCard(m)
	if kept != 1 {
		t.Fatalf("kept = %d, want 1", kept)
	}
	if got := feishuEnvelopeBytes + feishuJSONSize(card); got > feishuMaxCardBytes {
		t.Fatalf("card+envelope = %d bytes, want <= %d", got, feishuMaxCardBytes)
	}
	els := card["elements"].([]any)
	if len(els) != 1 {
		t.Fatalf("expected oversized action button to be dropped, got %d elements", len(els))
	}
	if !strings.Contains(els[0].(map[string]any)["text"].(map[string]any)["content"].(string), "short summary") {
		t.Fatalf("expected finding summary to stay intact when dropping oversized button")
	}

	// Non-monotonic small budget: "<<<<" (24 JSON bytes) truncated to 1-2 bytes
	// still expands to 6-12 JSON bytes, whereas "…" is 3 bytes.
	baseCard, _ := feishuCard(Message{Items: []Item{{Name: "placeholder", Summary: "x"}}, Limits: &Limits{}})
	title := baseCard["header"].(map[string]any)["title"].(map[string]any)
	div := baseCard["elements"].([]any)[0].(map[string]any)["text"].(map[string]any)
	title["content"] = ""
	div["content"] = ""
	emptySize := feishuEnvelopeBytes + feishuJSONSize(baseCard)
	// Pad body so empty title leaves 4 bytes headroom: "…" (3 bytes) fits, "<" (6 JSON bytes) does not.
	div["content"] = strings.Repeat("x", feishuMaxCardBytes-emptySize-4)
	title["content"] = "<<<<"
	feishuShrinkCard(baseCard, []map[string]any{title})
	if got := feishuEnvelopeBytes + feishuJSONSize(baseCard); got > feishuMaxCardBytes {
		t.Fatalf("tight card+envelope = %d bytes, want <= %d", got, feishuMaxCardBytes)
	}
	if got := title["content"].(string); got != ellipsis {
		t.Fatalf("tight title = %q, want %q", got, ellipsis)
	}
}

func TestFeishuKeepsFittingButtonAndRestoresTextWhenDroppingButton(t *testing.T) {
	// Card with long DetailURL that fits as a whole must keep its action button.
	fitting := Message{
		Items: []Item{{
			Severity:  "low",
			Name:      "x",
			DetailURL: "https://a/" + strings.Repeat("a", 15550),
		}},
		Limits: &Limits{},
	}
	fcard, _ := feishuCard(fitting)
	if got := feishuEnvelopeBytes + feishuJSONSize(fcard); got > feishuMaxCardBytes {
		t.Fatalf("fitting card+envelope = %d, want <= %d", got, feishuMaxCardBytes)
	}
	if els := fcard["elements"].([]any); len(els) != 2 {
		t.Fatalf("fitting card dropped its action button: got %d elements, want 2 (total=%d)", len(els), feishuEnvelopeBytes+feishuJSONSize(fcard))
	}

	// Near-cap button that survives the initial threshold yet overflows with empty text
	// must drop the button and restore the original text before re-shrinking.
	nearCap := Message{
		Items: []Item{{
			Severity:  "low",
			Name:      "keep-me",
			Summary:   "important details",
			DetailURL: "https://a/" + strings.Repeat("a", 15640),
		}},
		Limits: &Limits{},
	}
	ncard, _ := feishuCard(nearCap)
	if got := feishuEnvelopeBytes + feishuJSONSize(ncard); got > feishuMaxCardBytes {
		t.Fatalf("nearCap card+envelope = %d, want <= %d", got, feishuMaxCardBytes)
	}
	nels := ncard["elements"].([]any)
	if len(nels) != 1 {
		t.Fatalf("expected overflowing button to be dropped, got %d elements", len(nels))
	}
	if !strings.Contains(nels[0].(map[string]any)["text"].(map[string]any)["content"].(string), "important details") {
		t.Fatalf("expected finding text to be restored after dropping button")
	}
}
