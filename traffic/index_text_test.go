package traffic

import (
	"strings"
	"testing"
)

func TestIndexTextForDropsMarkupAndKeepsWords(t *testing.T) {
	body := []byte(`<!DOCTYPE html>
<html><head>
  <title>Login</title>
  <style>body { color: #fff } .x { margin: 0 }</style>
  <script>var token = "abc"; function boot() { return token }</script>
</head>
<body>
  <h1>Panel de administración</h1>
  <p>Servidor <b>Jenkins</b> sin autenticación en <code>/cli</code>.</p>
  <noscript>Activa JavaScript</noscript>
  <!-- comentario interno: no debe indexarse -->
</body></html>`)

	got := indexTextFor(body, "text/html; charset=utf-8")

	for _, want := range []string{"Panel de administración", "Jenkins", "sin autenticación", "/cli"} {
		if !strings.Contains(got, want) {
			t.Errorf("visible text lost %q\ngot: %s", want, got)
		}
	}
	for _, unwanted := range []string{"color: #fff", "var token", "comentario interno", "margin: 0", "Activa JavaScript", "<p>", "</html>"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("visible text kept %q\ngot: %s", unwanted, got)
		}
	}
}

func TestIndexTextForLeavesNonHTMLAlone(t *testing.T) {
	cases := []struct {
		name        string
		body        string
		contentType string
	}{
		{"json", `{"user":"admin","role":"root","token":"xyz"}`, "application/json"},
		{"plain", "nmap output: 22/tcp open ssh", "text/plain"},
		{"empty type", "22/tcp open ssh", ""},
		{"xml feed", `<?xml version="1.0"?><rss><item>hola</item></rss>`, "application/xml"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := indexTextFor([]byte(tc.body), tc.contentType)
			if got != tc.body {
				t.Errorf("body was rewritten\ngot:  %q\nwant: %q", got, tc.body)
			}
		})
	}
}

// A server that sends HTML as text/plain, or with no type at all, still gets
// its markup stripped: the leading tag decides.
func TestIndexTextForDetectsHTMLWithoutContentType(t *testing.T) {
	body := []byte("<html><body><p>secreto</p></body></html>")
	for _, ct := range []string{"", "text/plain"} {
		got := indexTextFor(body, ct)
		if strings.Contains(got, "<p>") {
			t.Errorf("content type %q: markup survived: %s", ct, got)
		}
		if !strings.Contains(got, "secreto") {
			t.Errorf("content type %q: text lost: %s", ct, got)
		}
	}
}

// Malformed input must never panic or hang; extra words are acceptable, a crash
// while recording a response is not.
func TestIndexTextForSurvivesMalformedMarkup(t *testing.T) {
	cases := []string{
		"<div unclosed",
		"<!-- never ends",
		"<script>never closed",
		"<",
		"<<<<>>>>",
		"<div class='x>text",
		"</div></div></div>",
		"<svg><path d='M0 0'/>hola</svg>",
		strings.Repeat("<div>", 500) + "fin" + strings.Repeat("</div>", 500),
	}
	for _, body := range cases {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic on %q: %v", body, r)
				}
			}()
			_ = indexTextFor([]byte(body), "text/html")
		}()
	}
}

func TestIndexTextForCollapsesWhitespace(t *testing.T) {
	body := []byte("<div>\n\n   hola   \n\t mundo  </div>")
	got := indexTextFor(body, "text/html")
	if got != "hola mundo" {
		t.Errorf("got %q, want %q", got, "hola mundo")
	}
}

// Entities are unescaped after the markup is gone, so an encoded tag stays
// text and is not stripped as if it were real markup.
func TestIndexTextForKeepsEncodedTagsAsText(t *testing.T) {
	body := []byte("<p>usa &lt;script&gt;alert(1)&lt;/script&gt; aqui</p>")
	got := indexTextFor(body, "text/html")
	if !strings.Contains(got, "<script>") {
		t.Errorf("encoded tag was lost: %s", got)
	}
}

func TestIndexTextForHandlesInvalidUTF8(t *testing.T) {
	body := []byte{'<', 'p', '>', 'a', 0xff, 0xfe, 'b', '<', '/', 'p', '>'}
	got := indexTextFor(body, "text/html")
	if strings.ContainsRune(got, 0xFFFD) {
		t.Errorf("replacement rune leaked into the index: %q", got)
	}
	if !strings.Contains(got, "a") || !strings.Contains(got, "b") {
		t.Errorf("valid bytes lost: %q", got)
	}
}

// The real-world ratio that motivated this change: markup dominates the body,
// so the indexed text must be a small fraction of it.
func TestIndexTextForShrinksTypicalPage(t *testing.T) {
	var b strings.Builder
	b.WriteString("<html><head><style>")
	for i := 0; i < 200; i++ {
		b.WriteString(".c" + strings.Repeat("x", 8) + "{color:#fff;margin:0}\n")
	}
	b.WriteString("</style><script>")
	for i := 0; i < 200; i++ {
		b.WriteString("function f" + strings.Repeat("y", 8) + "(){return 1}\n")
	}
	b.WriteString("</script></head><body><p>hallazgo real</p></body></html>")

	body := []byte(b.String())
	got := indexTextFor(body, "text/html")
	if len(got) >= len(body)/4 {
		t.Errorf("indexed %d bytes of %d, want a quarter or less", len(got), len(body))
	}
	if !strings.Contains(got, "hallazgo real") {
		t.Errorf("the visible text was lost: %q", got)
	}
}

// A '<' that does not open a tag is literal text. Before this, "a < b" kept only
// "a" and everything after it was read as a tag name, which lost the rest of the
// page from the index.
func TestIndexTextForKeepsTextAfterALiteralLessThan(t *testing.T) {
	cases := []struct {
		name string
		body string
		want []string
	}{
		{"comparison", `<p>a < b y c</p>`, []string{"a", "<", "b y c"}},
		{"numeric comparison", `<p>if x < 3 then fin</p>`, []string{"if x", "<", "3 then fin"}},
		{"no closing bracket", `<div>texto con < sin cerrar`, []string{"texto con", "<", "sin cerrar"}},
		{"adjacent", `<p>1<2</p>`, []string{"1", "<", "2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := indexTextFor([]byte(tc.body), "text/html")
			for _, want := range tc.want {
				if !strings.Contains(got, want) {
					t.Errorf("lost %q from %q: got %q", want, tc.body, got)
				}
			}
		})
	}
}

// Real tags must still be stripped: the literal-'<' fix must not turn markup
// into indexed text.
func TestIndexTextForStillStripsRealTags(t *testing.T) {
	body := `<div class="x"><b>negrita</b> y <script>var z = 1</script>texto</div>`
	got := indexTextFor([]byte(body), "text/html")
	for _, unwanted := range []string{"class=", "<b>", "var z", "<div"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("markup survived as text: %q in %q", unwanted, got)
		}
	}
	for _, want := range []string{"negrita", "texto"} {
		if !strings.Contains(got, want) {
			t.Errorf("lost %q: got %q", want, got)
		}
	}
}

func TestOpensTag(t *testing.T) {
	yes := []string{"<div", "<a", "<p>", "</p>", "<!doctype", "<?xml"}
	no := []string{"< ", "<3", "<", "< b", "<\n"}
	for _, s := range yes {
		if !opensTag([]byte(s)) {
			t.Errorf("opensTag(%q) = false, want true", s)
		}
	}
	for _, s := range no {
		if opensTag([]byte(s)) {
			t.Errorf("opensTag(%q) = true, want false", s)
		}
	}
}
