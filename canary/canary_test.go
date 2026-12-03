package canary

import (
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic/hookvm"
)

var canaryRe = regexp.MustCompile(`^axc-[0-9a-f]{16}$`)

func TestCanaryGenerateFormatAndUniqueness(t *testing.T) {
	seen := make(map[string]struct{}, 10_000)
	for i := 0; i < 10_000; i++ {
		tok := Generate()
		if !canaryRe.MatchString(tok) {
			t.Fatalf("Generate() = %q, want ^axc-[0-9a-f]{16}$", tok)
		}
		if _, dup := seen[tok]; dup {
			t.Fatalf("duplicate token generated: %q", tok)
		}
		seen[tok] = struct{}{}
	}
}

func TestCanaryContainsAndComment(t *testing.T) {
	tok := Generate()
	if !Contains("prefix "+tok+" suffix", tok) {
		t.Fatal("Contains missed an embedded token")
	}
	if Contains("no marker here", tok) {
		t.Fatal("Contains matched a non-matching text")
	}
	c := Comment(tok)
	if !strings.HasPrefix(c, "<!-- ") || !strings.HasSuffix(c, " -->") || !strings.Contains(c, tok) {
		t.Fatalf("Comment(%q) = %q, want <!-- %s -->", tok, c, tok)
	}
}

// Review focus 1 (onda 2): pathological HTML must never make the hook panic or
// drop the page. The marker lands before </html> when present, is appended
// when absent, and the hook stays out on non-HTML or already-marked bodies.
func TestCanaryHookPlantsMarker(t *testing.T) {
	tok := Generate()
	marker := Comment(tok)
	run := func(t *testing.T, contentType, body string) string {
		t.Helper()
		prog, err := hookvm.Compile("response", HookSource(tok))
		if err != nil {
			t.Fatalf("Compile(HookSource): %v", err)
		}
		headers := map[string][]string{}
		if contentType != "" {
			headers["Content-Type"] = []string{contentType}
		}
		resp := &hookvm.Response{Status: 200, Headers: headers, Body: []byte(body)}
		if err := prog.RunResponse(context.Background(), &hookvm.Request{}, resp, hookvm.RunOptions{}); err != nil {
			t.Fatalf("RunResponse: %v", err)
		}
		return string(resp.Body)
	}

	t.Run("before_close_html", func(t *testing.T) {
		got := run(t, "text/html; charset=utf-8", "<html><body>hello</body></html>")
		want := "<html><body>hello</body>" + marker + "</html>"
		if got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
	})

	t.Run("appended_when_truncated", func(t *testing.T) {
		got := run(t, "text/html", "<html><body>truncated")
		want := "<html><body>truncated" + marker
		if got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
	})

	t.Run("binary_body_with_invalid_utf8", func(t *testing.T) {
		body := string([]byte{0x68, 0x69, 0xff, 0xfe}) + "</html>"
		got := run(t, "text/html", body)
		want := string([]byte{0x68, 0x69, 0xff, 0xfe}) + marker + "</html>"
		if got != want {
			t.Fatalf("body = %q, want %q", got, want)
		}
	})

	t.Run("already_planted_is_unchanged", func(t *testing.T) {
		body := "<html><body>x</body>" + marker + "</html>"
		if got := run(t, "text/html", body); got != body {
			t.Fatalf("body = %q, want unchanged %q", got, body)
		}
	})

	t.Run("non_html_untouched", func(t *testing.T) {
		body := `{"ok":true}`
		if got := run(t, "application/json", body); got != body {
			t.Fatalf("body = %q, want unchanged %q", got, body)
		}
	})

	t.Run("no_content_type_untouched", func(t *testing.T) {
		body := "<html><body>x</body></html>"
		if got := run(t, "", body); got != body {
			t.Fatalf("body = %q, want unchanged %q", got, body)
		}
	})
}
