package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

func TestNormalizeSearXNGURL(t *testing.T) {
	ok := map[string]string{
		"":                                "",
		"  ":                              "",
		"http://searxng:8080":             "http://searxng:8080",
		"http://searxng:8080/":            "http://searxng:8080",
		"https://s.example.com/search":    "https://s.example.com",
		"https://s.example.com/sx/":       "https://s.example.com/sx",
		"https://s.example.com/sx/search": "https://s.example.com/sx",
		"http://127.0.0.1:8080/?q=x#f":    "http://127.0.0.1:8080",
	}
	for in, want := range ok {
		got, err := NormalizeSearXNGURL(in)
		if err != nil || got != want {
			t.Errorf("NormalizeSearXNGURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"searxng:8080", "ftp://h", "http://", "http://u:p@h:8080", "javascript:alert(1)"} {
		if got, err := NormalizeSearXNGURL(in); err == nil {
			t.Errorf("NormalizeSearXNGURL(%q) = %q, want error", in, got)
		}
	}
}

func searxngServer(t *testing.T, status int, body string, seen *http.Request) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = *r
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
}

func TestSearXNGSearchParsesAndLimits(t *testing.T) {
	var seen http.Request
	srv := searxngServer(t, 200, `{"results":[
		{"title":"A","url":"https://a.example","content":"da"},
		{"title":"no url","url":"","content":"x"},
		{"title":"B","url":"https://b.example","content":"db"},
		{"title":"C","url":"https://c.example","content":"dc"}]}`, &seen)
	defer srv.Close()

	res, err := SearXNGProbe(context.Background(), srv.URL, "", "go lang", 2)
	if err != nil {
		t.Fatal(err)
	}
	if seen.URL.Path != "/search" || seen.URL.Query().Get("format") != "json" || seen.URL.Query().Get("q") != "go lang" {
		t.Errorf("request = %s", seen.URL)
	}
	if len(res) != 2 || res[0].URL != "https://a.example" || res[0].Description != "da" || res[0].Position != 1 ||
		res[1].URL != "https://b.example" || res[1].Position != 2 {
		t.Errorf("results = %+v", res)
	}
}

func TestSearXNGSearchErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"json disabled": {403, "forbidden", "enable the json format"},
		"server error":  {500, "boom", "HTTP 500"},
		"not json":      {200, "<html>hi</html>", "non-JSON"},
	} {
		srv := searxngServer(t, tc.status, tc.body, nil)
		_, err := SearXNGProbe(context.Background(), srv.URL, "", "q", 3)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want containing %q", name, err, tc.want)
		}
	}
	if _, err := SearXNGProbe(context.Background(), "", "", "q", 3); err == nil {
		t.Error("empty base URL must be an error")
	}
}

func TestWithSearXNGToolGating(t *testing.T) {
	base := []actool.CoreTool{}
	on := WebSearchOpts{Enabled: true, Backend: BackendSearXNG, SearXNGURL: "http://searxng:8080"}
	if got := on.withSearXNG(base); len(got) != 1 || got[0].Name() != "web_search" {
		t.Fatalf("enabled searxng must add web_search, got %d tools", len(got))
	}
	if on.normaWebSearch() {
		t.Error("Norma's own web_search must stay off for searxng")
	}
	for name, o := range map[string]WebSearchOpts{
		"disabled":      {Enabled: false, Backend: BackendSearXNG, SearXNGURL: "http://s:8080"},
		"other backend": {Enabled: true, Backend: "ddgs"},
		"no url":        {Enabled: true, Backend: BackendSearXNG},
		"bad url":       {Enabled: true, Backend: BackendSearXNG, SearXNGURL: "ftp://x"},
	} {
		if got := o.withSearXNG(base); len(got) != 0 {
			t.Errorf("%s: added a tool", name)
		}
	}
	if !(WebSearchOpts{Enabled: true, Backend: "ddgs"}).normaWebSearch() {
		t.Error("other backends stay on Norma")
	}
}

func TestSearXNGToolRun(t *testing.T) {
	srv := searxngServer(t, 200, `{"results":[{"title":"A","url":"https://a.example","content":"da"}]}`, nil)
	defer srv.Close()
	tools := WebSearchOpts{Enabled: true, Backend: BackendSearXNG, SearXNGURL: srv.URL}.withSearXNG(nil)
	if len(tools) != 1 {
		t.Fatal("tool not built")
	}
	res, err := tools[0].Call(context.Background(), json.RawMessage(`{"query":"x","limit":50}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if out := res.Flatten(); !strings.Contains(out, `"backend": "searxng"`) || !strings.Contains(out, "https://a.example") {
		t.Errorf("output = %s", out)
	}
	res, _ = tools[0].Call(context.Background(), json.RawMessage(`{"query":"  "}`), nil)
	if out := res.Flatten(); !strings.Contains(out, "query must not be empty") {
		t.Errorf("empty query output = %s", out)
	}
}
