package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

// PG test (ARTEX_PG_DSN; skipped without one): the searxng backend through the
// settings API, the agent options and the target-gate exemptions.
func TestSearXNGSettingsAPI(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	m := s.m
	on, backend, _, _, _, proxy := m.WebSearch()
	t.Cleanup(func() {
		_ = m.SetSearXNGURL("")
		_ = m.SetWebSearch(on, backend, nil, nil, nil, &proxy)
	})
	settings := func() map[string]any {
		t.Helper()
		var got map[string]any
		if err := json.Unmarshal(request("GET", "/api/settings", "").Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}

	for _, bad := range []string{`"searxng:8080"`, `"ftp://x"`, `"http://u:p@searxng:8080"`} {
		if resp := request("PUT", "/api/settings", `{"searxng_base_url":`+bad+`}`); resp.Code != 400 {
			t.Fatalf("PUT searxng_base_url %s: HTTP %d, want 400", bad, resp.Code)
		}
	}

	// Selected without a URL: the tool stays off instead of failing at session build.
	if resp := request("PUT", "/api/settings", `{"web_search_enabled":true,"web_search_backend":"searxng","searxng_base_url":""}`); resp.Code != 200 {
		t.Fatalf("PUT: HTTP %d", resp.Code)
	}
	if o := m.WebSearchOpts(); o.Enabled {
		t.Fatalf("searxng without a URL must be disabled, got %+v", o)
	}

	if resp := request("PUT", "/api/settings", `{"searxng_base_url":"http://searxng:8080/search/"}`); resp.Code != 200 {
		t.Fatalf("PUT: HTTP %d", resp.Code)
	}
	if got := settings(); got["searxng_base_url"] != "http://searxng:8080" || got["web_search_backend"] != "searxng" {
		t.Fatalf("settings = %v", got)
	}
	if o := m.WebSearchOpts(); !o.Enabled || o.Backend != "searxng" || o.SearXNGURL != "http://searxng:8080" {
		t.Fatalf("opts = %+v", o)
	}
	if !slices.Contains(m.targetGateEndpoints(), "http://searxng:8080") {
		t.Fatalf("target gate endpoints = %v, want the SearXNG URL exempt", m.targetGateEndpoints())
	}

	// An omitted field keeps the stored URL; "" clears it.
	request("PUT", "/api/settings", `{"web_search_enabled":true}`)
	if m.SearXNGURL() != "http://searxng:8080" {
		t.Fatal("a partial PUT reset the URL")
	}
	request("PUT", "/api/settings", `{"searxng_base_url":""}`)
	if m.SearXNGURL() != "" {
		t.Fatal(`"" must clear the URL`)
	}
}

func TestSearXNGWebSearchTest(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	_ = s
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"results":[{"title":"A","url":"https://a.example","content":"d"}]}`))
	}))
	defer srv.Close()

	var got map[string]any
	resp := request("POST", "/api/settings/web-search/test", `{"web_search_backend":"searxng","searxng_base_url":"`+srv.URL+`"}`)
	_ = json.Unmarshal(resp.Body.Bytes(), &got)
	if resp.Code != 200 || got["ok"] != true || got["count"] != float64(1) || got["backend"] != "searxng" {
		t.Fatalf("test = HTTP %d %v", resp.Code, got)
	}
	resp = request("POST", "/api/settings/web-search/test", `{"web_search_backend":"searxng","searxng_base_url":"http://127.0.0.1:1"}`)
	_ = json.Unmarshal(resp.Body.Bytes(), &got)
	if got["ok"] != false || got["error"] == "" {
		t.Fatalf("unreachable instance must report ok=false with an error: %v", got)
	}
}
