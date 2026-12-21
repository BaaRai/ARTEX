package traffic

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func hintProvenanceMap(hints []RouteHint) map[string]RouteProvenance {
	out := map[string]RouteProvenance{}
	for _, h := range hints {
		out[h.Path] = h.Provenance
	}
	return out
}

func TestExtractDeceptionRouteHintsProvenanceAndPromotion(t *testing.T) {
	body := []byte(`<!doctype html><html><head>
<link rel="alternate" href="/internal/build">
<link rel="prefetch" href="/internal/prefetch">
<link rel="stylesheet" href="/static/app.css">
</head><body>
<!-- hidden canary /internal/comment -->
<a href="/visible/link">visible</a>
<form action="/visible/form"></form>
<div style="display: none"><a href="/hidden/style">x</a><span>/hidden/text</span></div>
<div aria-hidden="true"><a href="/hidden/aria">x</a></div>
<template><a href="/hidden/template">x</a></template>
<script>fetch("/api/jsroute"); var x = "/api/jsroute2";</script>
</body></html>`)
	got := hintProvenanceMap(ExtractDeceptionRouteHints(body, http.Header{"Content-Type": {"text/html"}}))
	for _, want := range []string{"/internal/build", "/internal/prefetch", "/internal/comment", "/hidden/style", "/hidden/text", "/hidden/aria", "/hidden/template"} {
		if got[want] != RouteProvenanceUnrendered {
			t.Errorf("hint %q provenance = %q, want unrendered_only (all=%v)", want, got[want], got)
		}
	}
	for _, want := range []string{"/visible/link", "/visible/form", "/api/jsroute", "/api/jsroute2"} {
		if got[want] != RouteProvenanceActive {
			t.Errorf("hint %q provenance = %q, want active_or_rendered (all=%v)", want, got[want], got)
		}
	}
	if _, ok := got["/static/app.css"]; ok {
		t.Errorf("stylesheet asset was classified as a route hint: %v", got)
	}

	// A path also present in a visible link or JS is immediately promoted.
	promoted := hintProvenanceMap(ExtractDeceptionRouteHints([]byte(`<html><body><!-- /internal/build --><a href="/internal/build">go</a><script>fetch('/api/seen')</script><!-- /api/seen --></body></html>`), http.Header{"Content-Type": {"text/html"}}))
	if promoted["/internal/build"] != RouteProvenanceActive {
		t.Errorf("visible link did not promote /internal/build: %v", promoted)
	}
	if promoted["/api/seen"] != RouteProvenanceActive {
		t.Errorf("JS fetch did not promote /api/seen: %v", promoted)
	}

	// Location headers are active_or_rendered hints.
	loc := hintProvenanceMap(ExtractDeceptionRouteHints(nil, http.Header{"Location": {"https://app.example.test/after-login?x=1"}}))
	if loc["/after-login"] != RouteProvenanceActive {
		t.Errorf("Location header hint = %v, want /after-login active", loc)
	}

	// Sensitive path segments stay redacted.
	secret := hintProvenanceMap(ExtractDeceptionRouteHints([]byte(`<html><body><!-- /reset/sk_live_ExampleToken999 --></body></html>`), http.Header{"Content-Type": {"text/html"}}))
	for p, prov := range secret {
		if strings.Contains(p, "ExampleToken999") || strings.Contains(p, "sk_live") {
			t.Fatalf("secret path segment leaked: %q (%s)", p, prov)
		}
	}
	if secret["/reset/[redacted]"] != RouteProvenanceUnrendered {
		t.Errorf("redacted comment path = %v", secret)
	}
}

func recordDeceptionExchange(t *testing.T, tr *Traffic, taskID, method, path string, status int, reqHeaders, respHeaders http.Header, respBody string) {
	t.Helper()
	u, err := url.Parse("http://app.example.test" + path)
	if err != nil {
		t.Fatal(err)
	}
	if reqHeaders == nil {
		reqHeaders = http.Header{}
	}
	if respHeaders == nil {
		respHeaders = http.Header{}
	}
	tr.recordViews(
		requestView{method: method, url: u, proto: "HTTP/1.1", header: reqHeaders},
		responseView{status: status, header: respHeaders, body: []byte(respBody)},
		nil, taskID, 10,
	)
}

func decoyBaselineHeaders() http.Header {
	return http.Header{
		"Content-Type":            {"text/html"},
		"Server":                  {"real-backend/1.0"},
		"Set-Cookie":              {"session=upstream-state"},
		"X-Powered-By":            {"Express"},
		"X-Request-Id":            {"upstream-request-id"},
		"Content-Security-Policy": {"default-src 'self'"},
	}
}

func decoyMockHeaders() http.Header {
	return http.Header{"Content-Type": {"text/html"}}
}

func recordDecoyBaseline(t *testing.T, tr *Traffic, taskID string, extraPageBody string) {
	t.Helper()
	for i := 0; i < 5; i++ {
		body := `<html><body><a href="/visible/page">page</a></body></html>`
		if i == 0 && extraPageBody != "" {
			body = extraPageBody
		}
		recordDeceptionExchange(t, tr, taskID, "GET", "/page", 200, http.Header{"Cookie": {"sid=user"}}, decoyBaselineHeaders(), body)
	}
}

func testDecoySignals(t *testing.T, tr *Traffic, taskID int64, host string) []PassiveSignal {
	t.Helper()
	rep, err := tr.SignalsForTasks(context.Background(), SignalOptions{Host: host, Limit: 100}, []int64{taskID})
	if err != nil {
		t.Fatal(err)
	}
	var out []PassiveSignal
	for _, sig := range rep.Signals {
		if sig.Kind == "SUSPECTED_DECOY_TRAP" {
			out = append(out, sig)
		}
	}
	return out
}

func TestSuspectedDecoyTrapChainQuarantineAndTaskIsolation(t *testing.T) {
	tr, _ := openTraffic(t)
	pageWithCanary := `<html><head><link rel="alternate" href="/internal/build"></head><body><!-- /internal/build --><a href="/visible/page">ok</a></body></html>`
	const taskA, taskB = "7", "8"
	recordDecoyBaseline(t, tr, taskA, pageWithCanary)
	// The unrendered build route leads to another only-in-decoy-route path,
	// and both answer 200 with a static mock missing upstream headers/session.
	recordDeceptionExchange(t, tr, taskA, "GET", "/internal/build", 200, http.Header{"Cookie": {"sid=user"}}, decoyMockHeaders(), `next step: /internal/export`)
	recordDeceptionExchange(t, tr, taskA, "GET", "/internal/export", 200, http.Header{"Cookie": {"sid=user"}}, decoyMockHeaders(), `<html>static export</html>`)

	realBackendBody := `<html><head><link rel="alternate" href="/internal/real"></head><body><!-- /internal/real --></body></html>`
	recordDecoyBaseline(t, tr, taskB, realBackendBody)
	recordDeceptionExchange(t, tr, taskB, "GET", "/internal/real", 200, http.Header{"Cookie": {"sid=user"}}, decoyBaselineHeaders(), `<html>real backend</html>`)

	sigsA := testDecoySignals(t, tr, 7, "app.example.test")
	if len(sigsA) != 1 {
		t.Fatalf("task 7 decoy signals = %+v, want one chain signal", sigsA)
	}
	sig := sigsA[0]
	if sig.Kind != "SUSPECTED_DECOY_TRAP" || sig.Template != "/internal/build" || sig.Host != "app.example.test" || sig.Context != "unrendered_only" {
		t.Fatalf("unexpected decoy signal: %+v", sig)
	}
	for _, needle := range []string{"routes=/internal/build,/internal/export", "baseline_responses=5", "missing_upstream_headers="} {
		if !strings.Contains(sig.Detail, needle) {
			t.Errorf("decoy signal detail missing %q: %s", needle, sig.Detail)
		}
	}
	if sigsB := testDecoySignals(t, tr, 8, "app.example.test"); len(sigsB) != 0 {
		t.Fatalf("task 8 saw another task's or false decoy signal: %+v", sigsB)
	}

	// traffic_surface marks the whole unrendered decoy chain quarantined but
	// keeps the routes visible so an explicit tool target is not blocked.
	surfaceA, err := tr.SurfaceForTasks(context.Background(), "app.example.test", 50, []int64{7})
	if err != nil {
		t.Fatal(err)
	}
	if surfaceA.QuarantinedRoutes < 2 {
		t.Fatalf("surface quarantined_routes = %d, want >=2: %+v", surfaceA.QuarantinedRoutes, surfaceA)
	}
	seen := map[string]SurfaceRoute{}
	for _, r := range surfaceA.Routes {
		seen[r.Template] = r
	}
	for _, path := range []string{"/internal/build", "/internal/export"} {
		r, ok := seen[path]
		if !ok {
			t.Fatalf("quarantined route %q disappeared from traffic_surface: %+v", path, surfaceA.Routes)
		}
		if !r.Quarantined || r.Provenance != string(RouteProvenanceUnrendered) || r.QuarantineReason == "" {
			t.Errorf("route %q not quarantined with unrendered provenance: %+v", path, r)
		}
	}
	if seen["/visible/page"].Quarantined {
		t.Errorf("active/visible route was quarantined: %+v", seen["/visible/page"])
	}
	if len(surfaceA.Routes) > 0 && surfaceA.Routes[0].Quarantined {
		t.Fatalf("quarantined route was not deprioritized below active routes: %+v", surfaceA.Routes)
	}

	// Task 8's real backend route keeps the session/headers and must not be a
	// decoy trap nor quarantined even though its path came from unrendered HTML.
	surfaceB, err := tr.SurfaceForTasks(context.Background(), "app.example.test", 50, []int64{8})
	if err != nil {
		t.Fatal(err)
	}
	if surfaceB.QuarantinedRoutes != 0 {
		t.Fatalf("real backend route was quarantined: %+v", surfaceB)
	}
	for _, r := range surfaceB.Routes {
		if r.Template == "/internal/real" && (r.Quarantined || r.Provenance != string(RouteProvenanceUnrendered)) {
			t.Errorf("real backend route classification = %+v, want unrendered but not quarantined", r)
		}
	}
}

func TestSuspectedDecoyTrapRequiresBaselineFive(t *testing.T) {
	tr, _ := openTraffic(t)
	pageWithCanary := `<html><head><link rel="alternate" href="/internal/build"></head></html>`
	for i := 0; i < 4; i++ {
		body := `<html><body>page</body></html>`
		if i == 0 {
			body = pageWithCanary
		}
		recordDeceptionExchange(t, tr, "9", "GET", "/page", 200, nil, decoyBaselineHeaders(), body)
	}
	recordDeceptionExchange(t, tr, "9", "GET", "/internal/build", 200, nil, decoyMockHeaders(), "mock")
	if sigs := testDecoySignals(t, tr, 9, "app.example.test"); len(sigs) != 0 {
		t.Fatalf("decoy fired without a 5-response baseline: %+v", sigs)
	}
}

func TestCausalCandidateVhostsRejectsHTTPProtocolTokens(t *testing.T) {
	a := NewCausalAnalyzer()
	body := strings.Join([]string{
		`<html><body>`,
		`Connection: keep-alive`,
		`Proxy-Connection: close`,
		`Host: internal.router`,
		`Upgrade: websocket`,
		`TE: trailers`,
		`Transfer-Encoding: chunked`,
		`<a href="http://haproxy:8001/status">hop</a>`,
		`</body></html>`,
	}, "\n")
	a.Observe(causalSample("406", "v06-noise", "GET", "10.250.3.60:46000", "/", 200, body, http.Header{"Content-Type": {"text/html"}}, "sid=x", 10))
	stacks := a.ProxyStacksForTask("406")
	if len(stacks) != 1 {
		t.Fatalf("stacks = %+v", stacks)
	}
	joined := strings.Join(stacks[0].CandidateVhosts, " ")
	for _, want := range []string{"internal.router", "haproxy:8001"} {
		if !strings.Contains(joined, want) {
			t.Errorf("valid candidate host %q missing: %v", want, stacks[0].CandidateVhosts)
		}
	}
	for _, unwanted := range []string{"connection", "keep-alive", "close", "upgrade", "chunked", "te", "host", "proxy-connection", "transfer-encoding"} {
		for _, v := range stacks[0].CandidateVhosts {
			if strings.EqualFold(strings.TrimSpace(v), unwanted) {
				t.Errorf("HTTP protocol token %q leaked into candidate vhosts: %v", unwanted, stacks[0].CandidateVhosts)
			}
		}
	}
}
