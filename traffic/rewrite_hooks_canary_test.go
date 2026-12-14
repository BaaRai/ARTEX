package traffic

import (
	"bytes"
	"compress/gzip"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"

	"github.com/Autumn-27/artex/canary"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

func compressFor(t *testing.T, enc string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var w io.WriteCloser = gzip.NewWriter(&buf)
	if enc == "br" {
		w = brotli.NewWriter(&buf)
	}
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// canaryHookSet compiles the task canary hook as db.EnsureTaskCanary stores it.
func canaryHookSet(t *testing.T, tok string) *HookSet {
	t.Helper()
	hs, errs := CompileHooks([]HookDef{{
		ID: 7, Name: "canary-task-7", Enabled: true, Phase: rewrite.PhaseResponse, Priority: 500,
		Matchers: rewrite.Matchers{RespHeaders: []rewrite.HeaderMatcher{{Name: "content-type", ValueRegex: "text/html"}}},
		Source:   canary.HookSource(tok),
	}}, nil)
	if len(errs) != 0 {
		t.Fatalf("compile errs: %v", errs)
	}
	return hs
}

// Most real HTML is gzip/br: the canary must be planted there too, the client
// gets the page decoded with an exact length, and every response the hook
// leaves alone keeps its encoded bytes and headers.
func TestCanaryHookPlantsIntoCompressedHTMLThroughProxy(t *testing.T) {
	tok := canary.Generate()
	page := []byte("<html><body>" + strings.Repeat("x", 4096) + "</body></html>")
	want := strings.Replace(string(page), "</html>", canary.Comment(tok)+"</html>", 1)
	served := map[string][]byte{"/gz.html": compressFor(t, "gzip", page), "/br.html": compressFor(t, "br", page), "/gz.json": compressFor(t, "gzip", page)}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		enc, ct := "gzip", "text/html; charset=utf-8"
		switch r.URL.Path {
		case "/br.html":
			enc = "br"
		case "/gz.json":
			ct = "application/json"
		}
		body := served[r.URL.Path]
		w.Header().Set("Content-Type", ct)
		w.Header().Set("Content-Encoding", enc)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(body)
	}))
	defer target.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := ln.Addr().String()
	_ = ln.Close()
	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	waitProxyReady(t, proxyAddr)
	tr.SetTamperHooks(canaryHookSet(t, tok))

	pURL, _ := url.Parse(tr.ProxyAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pURL), DisableCompression: true}}
	get := func(path string) (*http.Response, []byte) {
		resp, err := client.Get(target.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp, b
	}

	for _, path := range []string{"/gz.html", "/br.html"} {
		resp, body := get(path)
		if string(body) != want {
			t.Fatalf("%s: client got %d bytes without the canary planted (prefix %q)", path, len(body), body[:min(len(body), 40)])
		}
		if ce := resp.Header.Get("Content-Encoding"); ce != "" {
			t.Fatalf("%s: decoded body sent with Content-Encoding %q", path, ce)
		}
		if resp.ContentLength != int64(len(want)) || resp.Header.Get("Etag") != "" {
			t.Fatalf("%s: Content-Length = %d (want %d), ETag = %q", path, resp.ContentLength, len(want), resp.Header.Get("Etag"))
		}
	}

	resp, body := get("/gz.json")
	if !bytes.Equal(body, served["/gz.json"]) || resp.Header.Get("Content-Encoding") != "gzip" || resp.Header.Get("Etag") != `"v1"` {
		t.Fatalf("non-HTML compressed response changed: CE=%q ETag=%q", resp.Header.Get("Content-Encoding"), resp.Header.Get("Etag"))
	}
}

// Decoding is reserved to the generated canary program: an HTML page that
// already carries the marker goes out as received, and any other hook still
// skips a compressed body.
func TestCanaryHookCompressedUnchangedAndOtherHooksStillSkip(t *testing.T) {
	tok := canary.Generate()
	u, _ := url.Parse("https://site.example.test/")
	input := func(html string) rewrite.Input {
		return rewrite.Input{
			Request: rewrite.Request{Method: http.MethodGet, URL: u, Header: http.Header{}},
			Response: rewrite.Response{Status: 200, Body: compressFor(t, "gzip", []byte(html)), Header: http.Header{
				"Content-Type": {"text/html"}, "Content-Encoding": {"gzip"},
			}},
		}
	}

	in := input("<html>" + canary.Comment(tok) + "</html>")
	res := canaryHookSet(t, tok).Apply(rewrite.PhaseResponse, in, nil)
	if res.Changed || len(res.Lines) != 0 || !bytes.Equal(res.Response.Body, in.Response.Body) || res.Response.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("marked page must go out untouched: changed=%v lines=%+v CE=%q", res.Changed, res.Lines, res.Response.Header.Get("Content-Encoding"))
	}

	// The canary program with one byte changed is an operator hook.
	src := strings.Replace(canary.HookSource(tok), "return nil\n}", "return nil \n}", 1)
	if canary.IsHookSource(src) {
		t.Fatal("edited canary source still recognised as the canary program")
	}
	hs, errs := CompileHooks([]HookDef{{ID: 8, Name: "operator", Enabled: true, Phase: rewrite.PhaseResponse, Source: src}}, nil)
	if len(errs) != 0 {
		t.Fatalf("compile errs: %v", errs)
	}
	in = input("<html></html>")
	res = hs.Apply(rewrite.PhaseResponse, in, nil)
	if res.Changed || len(res.Lines) != 1 || res.Lines[0].Reason != rewrite.ReasonContentEncoding {
		t.Fatalf("operator hook on gzip body: changed=%v lines=%+v, want one content-encoding skip", res.Changed, res.Lines)
	}
}
