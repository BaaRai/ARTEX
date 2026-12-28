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
			if size == 0 || size > feishuBodyLimit {
				t.Fatalf("request body = %d bytes, want 1..%d", size, feishuBodyLimit)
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
