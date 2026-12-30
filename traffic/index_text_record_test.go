package traffic

import (
	"net/http"
	"strings"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

// recordPage records one synthetic exchange with an explicit response content
// type and waits for the background indexer, so the assertions read ex_fts and
// not ex_fts_pending. An empty contentType removes the header entirely, which
// is what a misconfigured server sends.
func recordPage(t *testing.T, tr *Traffic, host, path, contentType string, body []byte) {
	t.Helper()
	opts := []flowOpt{}
	if contentType == "" {
		opts = append(opts, func(f *mproxy.Flow) { f.Response.Header.Del("Content-Type") })
	} else {
		opts = append(opts, withRespType(contentType))
	}
	tr.record(newFlow(host, http.MethodGet, path, nil, body, opts...))
	if tr.ftsq != nil {
		tr.ftsq.wait()
	}
}

// A page recorded through the real path must stay searchable by the words a
// person can read, and must stop matching on the markup that was dropped.
func TestHTMLBodyStaysSearchableByVisibleText(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}

	page := `<html><head>
<style>.marcador-de-estilo-zzz{color:#fff}</style>
<script>var marcadorDeScriptZzz = "token-que-no-se-indexa"</script>
</head><body>
<h1>Panel Jenkins sin autenticacion</h1>
<p>El host 10.20.30.40 expone el puerto 8888 con lectura arbitraria de archivos.</p>
</body></html>`

	recordPage(t, tr, "jenkins.example", "/cli", "text/html; charset=utf-8", []byte(page))

	for _, term := range []string{"Jenkins", "autenticacion", "8888", "arbitraria"} {
		if got := secFTSRowsMatching(t, tr, term); got != 1 {
			t.Errorf("search %q matched %d rows, want 1: visible text must stay indexed", term, got)
		}
	}
	for _, term := range []string{"marcador-de-estilo-zzz", "marcadorDeScriptZzz", "token-que-no-se-indexa"} {
		if got := secFTSRowsMatching(t, tr, term); got != 0 {
			t.Errorf("search %q matched %d rows, want 0: script and style text must not be indexed", term, got)
		}
	}
}

// Non-HTML bodies keep every byte they had: a JSON secret must still be found.
func TestJSONBodyStillIndexedInFull(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}

	recordPage(t, tr, "api.example", "/login", "application/json",
		[]byte(`{"user":"admin","token":"valor-unico-zzz-123"}`))

	if got := secFTSRowsMatching(t, tr, "valor-unico-zzz-123"); got != 1 {
		t.Errorf("search matched %d rows, want 1: JSON must be indexed as-is", got)
	}
}

// A body recorded without a content type but starting with a tag is treated as
// markup, which is what a misconfigured server sends.
func TestHTMLWithoutContentTypeStillStripped(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}

	recordPage(t, tr, "misconfigured.example", "/", "",
		[]byte(`<html><body><p>contenido-real-abc</p><script>oculto-xyz</script></body></html>`))

	if got := secFTSRowsMatching(t, tr, "contenido-real-abc"); got != 1 {
		t.Errorf("visible text not indexed: %d rows", got)
	}
	if got := secFTSRowsMatching(t, tr, "oculto-xyz"); got != 0 {
		t.Errorf("script text was indexed: %d rows", got)
	}
}

// Large markup must not be clipped before extraction: a page whose visible text
// sits past maxIndexBody still has to be searchable.
func TestLargeHTMLIndexesTextBeyondTheRawClip(t *testing.T) {
	tr, _ := openTraffic(t)
	if tr.ftsq == nil {
		t.Skip("no full-text index in this build")
	}

	var b strings.Builder
	b.WriteString("<html><body><script>")
	for b.Len() < maxIndexBody+64*1024 {
		b.WriteString("var rellenoDeScriptZzz = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';\n")
	}
	b.WriteString("</script><p>aguja-final-zzz</p></body></html>")

	recordPage(t, tr, "big.example", "/big", "text/html", []byte(b.String()))

	if got := secFTSRowsMatching(t, tr, "aguja-final-zzz"); got != 1 {
		t.Errorf("text past the old clip point was not indexed: %d rows", got)
	}
}
