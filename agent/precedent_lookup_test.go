package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const precedentBypassAnswer = `{
  "protection": "waf",
  "total_reports": 41,
  "results": [
    {
      "id": 1234567,
      "title": "WAF bypass on the search endpoint",
      "program": "example",
      "weakness": "Cross-site Scripting (XSS) - Reflected",
      "vuln_class": "Cross-site scripting",
      "severity": "high",
      "votes": 42,
      "url": "https://hackerone.com/reports/1234567",
      "got_past": ["Web application firewalls", "Input filters and sanitisers"],
      "bypasses_earlier_report": [{"id": 765432, "title": "Earlier XSS", "url": "https://hackerone.com/reports/765432"}],
      "payloads": ["<svg onload=alert(1)>"],
      "passages": [{"heading": "Bypass", "text": "The filter only stripped script tags, so an svg onload handler still ran."}]
    }
  ]
}`

const precedentPlaybookAnswer = `{
  "topic": "SSRF",
  "total_reports": 812,
  "often_chained_with": [{"vuln_class": "Information disclosure", "reports_mentioning_both": 96}],
  "most_reported_programs": [{"program": "example", "n": 12}],
  "examples": [
    {
      "id": 4242,
      "title": "SSRF through the PDF renderer",
      "program": "example",
      "weakness": "Server-Side Request Forgery (SSRF)",
      "vuln_class": "Server-side request forgery",
      "severity": "critical",
      "votes": 88,
      "url": "https://hackerone.com/reports/4242",
      "requests_seen": ["POST /api/render"],
      "writeup_excerpt": "The renderer fetched any URL, including the metadata service.",
      "writeup_truncated": true
    }
  ]
}`

func TestNormalizePrecedentBaseURL(t *testing.T) {
	ok := map[string]string{
		"https://hexbrainai.com":      "https://hexbrainai.com",
		" https://hexbrainai.com/ ":   "https://hexbrainai.com",
		"http://127.0.0.1:3210":       "http://127.0.0.1:3210",
		"http://localhost:3210/":      "http://localhost:3210",
		"https://brain.example:8443/": "https://brain.example:8443",
	}
	for in, want := range ok {
		got, err := normalizePrecedentBaseURL(in)
		if err != nil || got != want {
			t.Errorf("normalizePrecedentBaseURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "hexbrainai.com", "http://hexbrainai.com", "ftp://hexbrainai.com",
		"https://user:pass@hexbrainai.com", "https://hexbrainai.com/api", "https://hexbrainai.com?x=1",
	} {
		if _, err := normalizePrecedentBaseURL(in); err == nil {
			t.Errorf("normalizePrecedentBaseURL(%q) unexpectedly succeeded", in)
		}
	}
}

func TestScrubPrecedentTextRemovesTargetIdentifiers(t *testing.T) {
	raw := "Cloudflare blocks https://shop.acme.test/cart?x=1 and 10.1.2.3:8443, also [2001:db8::1] and ops@acme.test; the filter strips script tags"
	got, redactions := scrubPrecedentText(raw)
	for _, leaked := range []string{"shop.acme.test", "10.1.2.3", "2001:db8", "ops@acme.test", "https://"} {
		if strings.Contains(got, leaked) {
			t.Fatalf("scrubbed text still carries %q: %q", leaked, got)
		}
	}
	if redactions < 4 {
		t.Fatalf("redactions = %d, want at least 4", redactions)
	}
	if !strings.Contains(got, "filter strips script tags") {
		t.Fatalf("scrubbing dropped the mechanism: %q", got)
	}

	plain, count := scrubPrecedentText("filter strips script tags and on* handlers")
	if plain != "filter strips script tags and on* handlers" || count != 0 {
		t.Fatalf("plain text changed: %q, %d", plain, count)
	}

	long, _ := scrubPrecedentText(strings.Repeat("a", 900))
	if len(long) > precedentMaxBlockedBytes {
		t.Fatalf("scrubbed text is %d bytes, want at most %d", len(long), precedentMaxBlockedBytes)
	}
}

func TestParsePrecedentQueryValidatesInput(t *testing.T) {
	q, redactions, err := parsePrecedentQuery([]byte(`{"kind":"bypass","protection":"waf","blocked_by":"filter blocks https://acme.test/x","limit":99}`))
	if err != nil || q.Kind != precedentKindBypass || q.Protection != "waf" || q.Limit != 10 || redactions != 1 {
		t.Fatalf("parse = %#v, %d, %v", q, redactions, err)
	}
	if strings.Contains(q.BlockedBy, "acme.test") {
		t.Fatalf("blocked_by was not scrubbed: %q", q.BlockedBy)
	}

	for _, in := range []string{
		`{"kind":"other"}`,
		`{"kind":"playbook"}`,
		`{"kind":"playbook","topic":"https://acme.test/login"}`,
		`{"kind":"bypass","protection":"nonsense"}`,
		`{"kind":"playbook","topic":"SSRF","protection":"waf"}`,
		`{"kind":"playbook","topic":"SSRF","blocked_by":"a filter"}`,
		`{"kind":"bypass","topic":"` + strings.Repeat("x", 80) + `"}`,
	} {
		if _, _, err := parsePrecedentQuery([]byte(in)); err == nil {
			t.Errorf("parsePrecedentQuery(%s) unexpectedly succeeded", in)
		}
	}
}

func TestPrecedentLookupSendsOnlyTheMechanism(t *testing.T) {
	var gotBody map[string]any
	var gotAuth, gotPath, gotMethod string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotAuth = r.Method, r.URL.Path, r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(precedentBypassAnswer))
	}))
	defer server.Close()

	client := newPrecedentClient(server.Client(), server.URL, "k-123", 1<<20, time.Minute)
	tool := precedentLookupTool(client)
	res := callGuardTool(t, tool, `{"kind":"bypass","protection":"waf","blocked_by":"filter strips script tags, target https://shop.acme.test/cart from 10.1.2.3"}`)
	if res.IsError {
		t.Fatalf("tool failed: %s", res.Flatten())
	}
	if gotMethod != http.MethodPost || gotPath != "/api/v1/find_bypasses" {
		t.Fatalf("request = %s %s", gotMethod, gotPath)
	}
	if gotAuth != "Bearer k-123" {
		t.Fatalf("Authorization = %q", gotAuth)
	}
	if gotBody["protection"] != "waf" || gotBody["limit"] != float64(5) || gotBody["excerpt_chars"] != float64(precedentPassageChars) {
		t.Fatalf("body = %#v", gotBody)
	}
	description, _ := gotBody["blocked_by"].(string)
	for _, leaked := range []string{"shop.acme.test", "10.1.2.3"} {
		if strings.Contains(description, leaked) {
			t.Fatalf("description sent %q: %q", leaked, description)
		}
	}
	raw, _ := json.Marshal(gotBody)
	for _, key := range []string{"asset", "host", "url", "scope", "target"} {
		if strings.Contains(strings.ToLower(string(raw)), `"`+key+`"`) {
			t.Fatalf("request body carries a %q field: %s", key, raw)
		}
	}

	text := res.Flatten()
	for _, want := range []string{"https://hackerone.com/reports/1234567", "got past: Web application firewalls", "description sent:", "removed 2 target identifier"} {
		if !strings.Contains(text, want) {
			t.Fatalf("result is missing %q:\n%s", want, text)
		}
	}
	if !strings.Contains(text, "not evidence that this target is affected") {
		t.Fatalf("result is not framed as reference material:\n%s", text)
	}
}

func TestPrecedentLookupCachesAndMapsStatus(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_, _ = w.Write([]byte(precedentBypassAnswer))
	}))
	defer server.Close()
	client := newPrecedentClient(server.Client(), server.URL, "", 1<<20, time.Minute)
	for i := 0; i < 3; i++ {
		if _, err := client.lookup(context.Background(), precedentQuery{Kind: precedentKindBypass, Protection: "waf", Limit: 5}); err != nil {
			t.Fatalf("lookup: %v", err)
		}
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("upstream requests = %d, want cached", got)
	}

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		want    string
	}{
		{"refused", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"No vulnerability class or weakness matches \"qqq\"."}`))
		}, `was refused: No vulnerability class or weakness matches "qqq".`},
		{"needs key", func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}, precedentKeyEnv},
		{"rate limited", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, "rate limited"},
		{"oversized", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, precedentBypassAnswer) }, "exceeded the"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			maxBytes := int64(1 << 20)
			if tc.name == "oversized" {
				maxBytes = 64
			}
			c := newPrecedentClient(srv.Client(), srv.URL, "", maxBytes, time.Minute)
			_, err := c.lookup(context.Background(), precedentQuery{Kind: precedentKindBypass, Protection: "waf", Limit: 5})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestPrecedentLookupDoesNotFollowRedirects(t *testing.T) {
	var redirected atomic.Bool
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected.Store(true)
		_, _ = w.Write([]byte(precedentBypassAnswer))
	}))
	defer destination.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusFound)
	}))
	defer origin.Close()
	client := newPrecedentClient(nil, origin.URL, "", 1<<20, time.Minute)
	if _, err := client.lookup(context.Background(), precedentQuery{Kind: precedentKindBypass, Protection: "waf", Limit: 5}); err == nil {
		t.Fatal("lookup followed a redirect")
	}
	if redirected.Load() {
		t.Fatal("the redirect destination was reached")
	}
}

func TestPrecedentPlaybookRendersExamples(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/get_testing_playbook" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(precedentPlaybookAnswer))
	}))
	defer server.Close()
	res := callGuardTool(t, precedentLookupTool(newPrecedentClient(server.Client(), server.URL, "", 1<<20, time.Minute)),
		`{"kind":"playbook","topic":"SSRF"}`)
	if res.IsError {
		t.Fatalf("tool failed: %s", res.Flatten())
	}
	text := res.Flatten()
	for _, want := range []string{"How SSRF has been found before: 812 disclosed reports.", "Often chained with: Information disclosure (96)",
		"https://hackerone.com/reports/4242", "requests seen: POST /api/render", "excerpt cut by the service"} {
		if !strings.Contains(text, want) {
			t.Fatalf("result is missing %q:\n%s", want, text)
		}
	}
}

func TestPrecedentLookupListsProtections(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"protections":[{"protection":"waf","name":"Web application firewalls","covers":"Cloudflare, Akamai","reports":128}]}`))
	}))
	defer server.Close()
	res := callGuardTool(t, precedentLookupTool(newPrecedentClient(server.Client(), server.URL, "", 1<<20, time.Minute)), `{"kind":"bypass"}`)
	if res.IsError || !strings.Contains(res.Flatten(), "- waf: Web application firewalls (128 reports)") {
		t.Fatalf("list result = %s", res.Flatten())
	}
}

func TestPrecedentLookupWithoutEndpointNamesTheSetting(t *testing.T) {
	t.Setenv(precedentBaseURLEnv, "")
	res := callGuardTool(t, precedentLookupTool(nil), `{"kind":"bypass","protection":"waf"}`)
	if !res.IsError || !strings.Contains(res.Flatten(), precedentBaseURLEnv) {
		t.Fatalf("result = %s", res.Flatten())
	}
}

func TestPrecedentLookupCapsTheRenderedAnswer(t *testing.T) {
	huge := strings.Repeat("passage text ", 100)
	results := []map[string]any{}
	for i := 1; i <= 40; i++ {
		results = append(results, map[string]any{
			"id": i, "title": "report " + strconv.Itoa(i),
			"url":      "https://hackerone.com/reports/" + strconv.Itoa(i),
			"passages": []map[string]any{{"heading": "h", "text": huge}, {"heading": "h2", "text": huge}},
		})
	}
	answer, _ := json.Marshal(map[string]any{"protection": "waf", "total_reports": len(results), "results": results})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(answer) }))
	defer server.Close()
	res := callGuardTool(t, precedentLookupTool(newPrecedentClient(server.Client(), server.URL, "", 1<<20, time.Minute)),
		`{"kind":"bypass","protection":"waf"}`)
	if res.IsError {
		t.Fatalf("tool failed: %s", res.Flatten())
	}
	text := res.Flatten()
	if len(text) > precedentMaxRenderedBytes+4096 {
		t.Fatalf("rendered result is %d bytes, over the output budget", len(text))
	}
	if !strings.Contains(text, "truncated at the output budget") {
		t.Fatalf("result does not say it was cut:\n%s", text[:200])
	}
}

func TestPrecedentLookupIsSeededForPlannerAndWorker(t *testing.T) {
	for _, seed := range BuiltinToolSeeds() {
		if seed.Key != precedentToolName {
			continue
		}
		if len(seed.Agents) != 2 || seed.Agents[0] != "planner" || seed.Agents[1] != "worker" {
			t.Fatalf("%s bindings = %#v, want planner and worker", precedentToolName, seed.Agents)
		}
		return
	}
	t.Fatalf("%s is missing from the built-in tool catalog", precedentToolName)
}

func TestDropUnconfiguredPrecedentTools(t *testing.T) {
	ts := NewToolSet(nil, "")
	all := ts.WorkerTools()

	t.Setenv(precedentBaseURLEnv, "")
	if len(ts.DropUnconfiguredPrecedentTools(all)) >= len(all) {
		t.Fatal("expected the tool to be removed when no endpoint is configured")
	}
	t.Setenv(precedentBaseURLEnv, "https://hexbrainai.example")
	kept := toolNameSet(ts.DropUnconfiguredPrecedentTools(all))
	if !kept[precedentToolName] {
		t.Fatal("expected the tool to be kept when an endpoint is configured")
	}
}
