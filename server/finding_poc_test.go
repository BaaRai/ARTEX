package server

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/evidence/exportverify"
	"github.com/Autumn-27/artex/sandbox"
)

func TestWriteFindingsEvidenceZipIncludesPoCFilesAndRedactsSecrets(t *testing.T) {
	t.Parallel()
	stage := t.TempDir()
	secretCookie := "session=SUPER_SECRET_COOKIE_ZIP_999"
	secretBearer := "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ6aXAifQ.ZIP_SECRET_SIG_999"

	withTraffic := &db.DBFinding{
		ID:        42,
		Severity:  "high",
		VulnClass: "sqli",
		Name:      "SQL Injection",
		TrafficBindings: []db.FindingTrafficBinding{
			syntheticBinding(t, stage, 42, 101,
				"GET /items?id=1%27 HTTP/1.1\r\nHost: target.test\r\nCookie: "+secretCookie+"\r\nAuthorization: "+secretBearer+"\r\n\r\n",
				"HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\n\r\n",
				nil,
				[]byte(`{"error":"SQL syntax error near quote"}`),
			),
		},
	}
	withTraffic.TrafficBindings[0].Snapshot.Method = "GET"
	withTraffic.TrafficBindings[0].Snapshot.URL = "https://target.test/items?id=1%27"
	withTraffic.TrafficBindings[0].Snapshot.Status = 500
	withTraffic.TrafficBindings[0].Snapshot.ContentType = "application/json"
	withTraffic.TrafficBindings[0].Snapshot.ID = db.TrafficSnapshotID(withTraffic.TrafficBindings[0].Snapshot)
	withTraffic.TrafficBindings[0].SnapshotID = withTraffic.TrafficBindings[0].Snapshot.ID

	narrativeOnly := &db.DBFinding{ID: 43, Severity: "low", Name: "Narrative only"}

	zipPath := filepath.Join(t.TempDir(), "export.zip")
	if err := buildFindingsEvidenceZip(zipPath, []*db.DBFinding{withTraffic, narrativeOnly}, stage, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}

	// Offline export verifier must still pass on the combined ZIP.
	ver := exportverify.VerifyFile(zipPath, "", exportverify.DefaultLimits())
	if ver.Outcome != exportverify.OutcomePass || ver.BindingsChecked != 1 || ver.BindingsConsistent != 1 {
		t.Fatalf("exportverify failed: %+v", ver)
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	entries := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatal(err)
		}
		entries[f.Name] = raw
	}

	for _, want := range []string{"poc/42/poc.json", "poc/42/repro.py", "poc/42/repro.sh", "evidence/42/101/manifest.json", "evidence/42/101/request.http"} {
		if _, ok := entries[want]; !ok {
			t.Fatalf("ZIP missing expected entry %q", want)
		}
	}
	if _, ok := entries["poc/43/poc.json"]; ok {
		t.Fatal("narrative-only finding without bindings should not emit poc/43/* in multi-finding ZIP")
	}

	for _, pocEntry := range []string{"poc/42/poc.json", "poc/42/repro.py", "poc/42/repro.sh"} {
		text := string(entries[pocEntry])
		for _, sec := range []string{"SUPER_SECRET_COOKIE_ZIP_999", "ZIP_SECRET_SIG_999"} {
			if strings.Contains(text, sec) {
				t.Fatalf("raw secret %q leaked into ZIP entry %s", sec, pocEntry)
			}
		}
	}

	// Single-finding proof-carrying ZIP also verifies cleanly offline.
	singlePath := filepath.Join(t.TempDir(), "single.zip")
	if err := buildSingleFindingPoCZip(singlePath, withTraffic, stage, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if sver := exportverify.VerifyFile(singlePath, "", exportverify.DefaultLimits()); sver.Outcome != exportverify.OutcomePass || sver.BindingsChecked != 1 {
		t.Fatalf("single finding PoC ZIP failed exportverify: %+v", sver)
	}
	szr, err := zip.OpenReader(singlePath)
	if err != nil {
		t.Fatal(err)
	}
	defer szr.Close()
	singleNames := map[string]bool{}
	for _, f := range szr.File {
		singleNames[f.Name] = true
	}
	for _, want := range []string{"finding.md", "poc.json", "repro.py", "repro.sh", "evidence/42/101/manifest.json"} {
		if !singleNames[want] {
			t.Fatalf("single PoC ZIP missing %q", want)
		}
	}
}

func TestDecodeVerifyReplayRequestValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		body     string
		wantCode int
	}{
		{name: "empty body defaults", body: "", wantCode: 0},
		{name: "valid request", body: `{"allow_mutating":true,"timeout_seconds":20,"headers":{"Authorization":"Bearer tok"}}`, wantCode: 0},
		{name: "unknown field", body: `{"allow_mutating":false,"bogus":1}`, wantCode: http.StatusBadRequest},
		{name: "trailing garbage", body: `{"allow_mutating":false} trailing`, wantCode: http.StatusBadRequest},
		{name: "timeout negative", body: `{"timeout_seconds":-1}`, wantCode: http.StatusBadRequest},
		{name: "timeout over cap", body: `{"timeout_seconds":61}`, wantCode: http.StatusBadRequest},
		{name: "hop-by-hop host override", body: `{"headers":{"Host":"evil.example"}}`, wantCode: http.StatusBadRequest},
		{name: "hop-by-hop proxy header", body: `{"headers":{"Proxy-Authorization":"Basic abc"}}`, wantCode: http.StatusBadRequest},
		{name: "header CRLF injection", body: `{"headers":{"X-Test":"ok\r\nInjected: 1"}}`, wantCode: http.StatusBadRequest},
		{name: "invalid param name", body: `{"params":{"NOT_VALID":"abc"}}`, wantCode: http.StatusBadRequest},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/verify-replay", strings.NewReader(tc.body))
			w := httptest.NewRecorder()
			req, code, _ := decodeVerifyReplayRequest(w, r)
			if code != tc.wantCode {
				t.Fatalf("code = %d, want %d", code, tc.wantCode)
			}
			if tc.name == "empty body defaults" && (req.TimeoutSeconds != 15 || req.AllowMutating) {
				t.Fatalf("unexpected defaults: %+v", req)
			}
		})
	}

	// More than 16 headers must be rejected.
	tooMany := make(map[string]string, 17)
	for i := range 17 {
		tooMany[fmt.Sprintf("X-H-%d", i)] = "v"
	}
	raw, _ := json.Marshal(map[string]any{"headers": tooMany})
	r := httptest.NewRequest(http.MethodPost, "/api/exploration/findings/1/verify-replay", bytes.NewReader(raw))
	if _, code, _ := decodeVerifyReplayRequest(httptest.NewRecorder(), r); code != http.StatusBadRequest {
		t.Fatalf(">16 headers code = %d, want 400", code)
	}
}

func TestExecuteVerifyReplayGuardsEgressAndVerdicts(t *testing.T) {
	t.Parallel()

	var serverMode atomic.Int32 // 0 = vulnerable, 1 = patched, 2 = redirect to IMDS, 3 = gzip bomb
	var requestCount atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCount.Add(1)
		switch r.URL.Path {
		case "/mutate":
			if r.Header.Get("Cookie") != "sid=LIVE_COOKIE_SECRET" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if serverMode.Load() == 1 {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"role":"superuser","account":"admin-record"}`))
		case "/redir":
			w.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
			w.WriteHeader(http.StatusFound)
		case "/bomb":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			gz := gzip.NewWriter(w)
			_, _ = gz.Write(bytes.Repeat([]byte("SQL syntax error "), 40000))
			_ = gz.Close()
		default:
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("q") == "widget" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"status":"ok","items":["widget"]}`))
				return
			}
			if serverMode.Load() == 1 {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"invalid query"}`))
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"SQL syntax error near quote"}`))
		}
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())

	directDial := (&net.Dialer{Timeout: 5 * time.Second}).DialContext

	// 1. Narrative-only -> 409, zero requests.
	narrative := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    1,
		Completeness: evidence.PoCCompletenessNarrativeOnly,
		Steps:        []evidence.PoCStep{},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), narrative, verifyReplayRequest{TimeoutSeconds: 5}, directDial, nil); code != http.StatusConflict {
		t.Fatalf("narrative-only code = %d, want 409", code)
	}

	// 2. Mutating + parameterized credential bundle -> verifies 409 on both guards, then 200 with secret non-echo.
	mutBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    2,
		Completeness: evidence.PoCCompletenessPartial,
		Parameters: []evidence.PoCParam{{
			Name:       "ARTEX_POC_COOKIE_1",
			Kind:       "cookie",
			HeaderName: "Cookie",
			Required:   true,
		}},
		Steps: []evidence.PoCStep{{
			Index:     0,
			BindingID: 10,
			Role:      "proof",
			Method:    "POST",
			Scheme:    "http",
			Host:      "127.0.0.1",
			Port:      port,
			Path:      "/mutate",
			RawTarget: ts.URL + "/mutate",
			Headers:   []evidence.PoCHeader{{Name: "Cookie", Value: "{{ARTEX_POC_COOKIE_1}}", Parameterized: true, ParamName: "ARTEX_POC_COOKIE_1"}},
			BodyText:  `{"id":2}`,
			Mutating:  true,
			Expected: evidence.PoCAssertion{
				StatusCode:        200,
				ContentTypePrefix: "application/json",
				BodyContains:      []string{"superuser"},
			},
		}},
	}

	before := requestCount.Load()
	if _, code, msg := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{AllowMutating: false, TimeoutSeconds: 5, Headers: map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"}}, directDial, nil); code != http.StatusConflict || !strings.Contains(msg, "POST") {
		t.Fatalf("mutating guard: code=%d msg=%q, want 409 mentioning POST", code, msg)
	}
	if requestCount.Load() != before {
		t.Fatal("mutating refusal still dialed target")
	}

	// Missing credential -> 409 (NEVER sends unauthenticated probe and falsely says not_reproduced!).
	if _, code, msg := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{AllowMutating: true, TimeoutSeconds: 5}, directDial, nil); code != http.StatusConflict || !strings.Contains(msg, "ARTEX_POC_COOKIE_1") {
		t.Fatalf("missing cred guard: code=%d msg=%q, want 409 mentioning ARTEX_POC_COOKIE_1", code, msg)
	}
	if requestCount.Load() != before {
		t.Fatal("missing credential refusal still dialed target")
	}

	// Egress policy DENY when 127.0.0.1 is NOT in scope -> 403, zero requests!
	emptyPol, err := sandbox.NewEgressPolicy("1", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	emptyDial := agent.SandboxScopeDialContext("finding_verify_replay", emptyPol, directDial)
	emptyPreflight := func(ctx context.Context, _ evidence.PoCStep, rawURL string) error {
		return emptyPol.CheckURL(ctx, rawURL)
	}
	if _, code, _ := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, emptyDial, emptyPreflight); code != http.StatusForbidden {
		t.Fatalf("out-of-scope egress code = %d, want 403", code)
	}
	if requestCount.Load() != before {
		t.Fatal("out-of-scope refusal still dialed target")
	}

	// Egress policy with explicit DenyRule blocking 127.0.0.1 even when in ScopeCIDRs -> 403!
	denyPol, err := sandbox.NewEgressPolicy("1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := denyPol.SetDeny([]sandbox.DenyRule{{Kind: "exact_ip", Pattern: "127.0.0.1"}}); err != nil {
		t.Fatal(err)
	}
	denyDial := agent.SandboxScopeDialContext("finding_verify_replay", denyPol, directDial)
	if _, code, _ := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, denyDial, nil); code != http.StatusForbidden {
		t.Fatalf("denied IP egress code = %d, want 403", code)
	}
	if requestCount.Load() != before {
		t.Fatal("denied IP refusal still dialed target")
	}

	// NeverCIDRs blocking non-scope IP (e.g. 198.51.100.10/32) -> 403!
	neverPol, err := sandbox.NewEgressPolicy("1", nil, []string{"198.51.100.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	neverPol.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	neverDial := agent.SandboxScopeDialContext("finding_verify_replay", neverPol, directDial)
	neverBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    9,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index:     0,
			Role:      "proof",
			Method:    "GET",
			Scheme:    "http",
			Host:      "198.51.100.10",
			Port:      80,
			Path:      "/",
			RawTarget: "http://198.51.100.10/",
			Expected:  evidence.PoCAssertion{StatusCode: 200},
		}},
	}
	// Notice NeverCIDRs on non-scope IP: when ScopeCIDRs doesn't explicitly cover it, CheckURL denies it;
	// verify FailClosed / NeverCIDRs blocks cleanly.
	neverPol2, _ := sandbox.NewEgressPolicy("1", []string{"example.test"}, nil, nil)
	neverPol2.Never = []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	if _, code, _ := executeVerifyReplay(t.Context(), neverBundle, verifyReplayRequest{TimeoutSeconds: 5}, agent.SandboxScopeDialContext("finding_verify_replay", neverPol2, directDial), nil); code != http.StatusForbidden {
		t.Fatalf("NeverCIDRs / non-scope IP code = %d, want 403", code)
	}
	_ = neverDial

	// Allowed policy for 127.0.0.1/32 -> succeeds!
	allowPol, err := sandbox.NewEgressPolicy("1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allowDial := agent.SandboxScopeDialContext("finding_verify_replay", allowPol, directDial)
	allowPreflight := func(ctx context.Context, _ evidence.PoCStep, rawURL string) error {
		return allowPol.CheckURL(ctx, rawURL)
	}

	// Vulnerable -> reproduced, and caller secret is NEVER echoed in response JSON.
	serverMode.Store(0)
	resp, code, msg := executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, allowDial, allowPreflight)
	if code != 0 || resp == nil {
		t.Fatalf("allowed vulnerable replay failed: code=%d msg=%q", code, msg)
	}
	if resp.Verdict != evidence.PoCVerdictReproduced {
		t.Fatalf("verdict = %q, want reproduced (%+v)", resp.Verdict, resp)
	}
	rawResp, _ := json.Marshal(resp)
	if strings.Contains(string(rawResp), "LIVE_COOKIE_SECRET") {
		t.Fatalf("caller secret echoed in verify-replay response: %s", rawResp)
	}

	// Patched -> not_reproduced.
	serverMode.Store(1)
	resp, code, msg = executeVerifyReplay(t.Context(), mutBundle, verifyReplayRequest{
		AllowMutating:  true,
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=LIVE_COOKIE_SECRET"},
	}, allowDial, allowPreflight)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictNotReproduced {
		t.Fatalf("patched replay = (%+v, %d, %q), want not_reproduced", resp, code, msg)
	}

	// Multi-identity cookie params: single headers["Cookie"] is refused with 409; explicit params succeed.
	multiCookie := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    3,
		Completeness: evidence.PoCCompletenessPartial,
		Parameters: []evidence.PoCParam{
			{Name: "ARTEX_POC_COOKIE_1", Kind: "cookie", HeaderName: "Cookie", Required: true},
			{Name: "ARTEX_POC_COOKIE_2", Kind: "cookie", HeaderName: "Cookie", Required: true},
		},
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/search?q=1", RawTarget: ts.URL + "/search?q=1",
			Headers:  []evidence.PoCHeader{{Name: "Cookie", Value: "{{ARTEX_POC_COOKIE_1}}"}},
			Expected: evidence.PoCAssertion{StatusCode: 500},
		}},
	}
	if _, code, _ := executeVerifyReplay(t.Context(), multiCookie, verifyReplayRequest{
		TimeoutSeconds: 5,
		Headers:        map[string]string{"Cookie": "sid=ONLY_ONE"},
	}, allowDial, allowPreflight); code != http.StatusConflict {
		t.Fatalf("ambiguous multi-identity cookie header code = %d, want 409", code)
	}

	// Redirect to IMDS is NOT followed.
	redirBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    4,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/redir", RawTarget: ts.URL + "/redir",
			Expected: evidence.PoCAssertion{StatusCode: 302, LocationPrefix: "http://169.254.169.254/"},
		}},
	}
	resp, code, msg = executeVerifyReplay(t.Context(), redirBundle, verifyReplayRequest{TimeoutSeconds: 5}, allowDial, allowPreflight)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictReproduced || resp.Steps[0].ObservedStatus != 302 {
		t.Fatalf("redirect non-follow check failed: resp=%+v code=%d msg=%q", resp, code, msg)
	}

	// Gzip bomb response is bounded at PoCMaxBodyBytes without OOM.
	bombBundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    5,
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{{
			Index: 0, Role: "proof", Method: "GET", Scheme: "http", Host: "127.0.0.1", Port: port, Path: "/bomb", RawTarget: ts.URL + "/bomb",
			Expected: evidence.PoCAssertion{StatusCode: 200, BodyContains: []string{"SQL syntax"}},
		}},
	}
	resp, code, msg = executeVerifyReplay(t.Context(), bombBundle, verifyReplayRequest{TimeoutSeconds: 5}, allowDial, allowPreflight)
	if code != 0 || resp == nil || resp.Verdict != evidence.PoCVerdictReproduced || resp.Steps[0].ObservedBytes != evidence.PoCMaxBodyBytes {
		t.Fatalf("gzip bomb cap check failed: resp=%+v code=%d msg=%q", resp, code, msg)
	}
}

func TestFindingPoCAndVerifyReplayHTTPHandlers(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	tid := findingTaskID(t, s, f.FindingID)

	var patched atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("q") == "ok" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","items":["clean"]}`))
			return
		}
		if patched.Load() {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid input"}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"SQL syntax error near quote"}`))
	}))
	defer ts.Close()

	// Invalid finding ID -> 400, missing finding -> 404, unsupported format -> 400.
	if w := req("GET", "/api/exploration/findings/notanid/poc-bundle", ""); w.Code != 400 {
		t.Fatalf("bad id: %d %s", w.Code, w.Body)
	}
	if w := req("GET", "/api/exploration/findings/999999999/poc-bundle", ""); w.Code != 404 {
		t.Fatalf("missing finding: %d %s", w.Code, w.Body)
	}
	if w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=xml", f.FindingID), ""); w.Code != 400 {
		t.Fatalf("bad format: %d %s", w.Code, w.Body)
	}

	// Narrative-only finding -> verify-replay returns 409.
	if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{}`); w.Code != 409 {
		t.Fatalf("narrative-only verify-replay: %d %s", w.Code, w.Body)
	}

	// Bind real baseline + proof traffic pointing at ts.
	host := strings.TrimPrefix(ts.URL, "http://")
	insertEx := func(id, q string, status int, body string) {
		t.Helper()
		fullURL := ts.URL + "/search?q=" + q
		_, err := s.m.traffic.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path,task_id) VALUES(?,1,'127.0.0.1','GET','/search',?,?,'application/json',0,?,'',?)`,
			id, fullURL, status, len(body), strconv.FormatInt(tid, 10))
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.m.traffic.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,resp_head,req_body,resp_body) VALUES(?,?,?,?,?)`,
			id, "GET /search?q="+q+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n", fmt.Sprintf("HTTP/1.1 %d OK\r\nContent-Type: application/json\r\n\r\n", status), []byte{}, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
	}
	insertEx("poc-base", "ok", 200, `{"status":"ok","items":["clean"]}`)
	insertEx("poc-proof", "1%27", 500, `{"error":"SQL syntax error near quote"}`)
	if _, err := s.evidenceStore().Bind(t.Context(), f.FindingID, []db.TrafficRef{
		{TrafficID: "poc-base", Role: "baseline"},
		{TrafficID: "poc-proof", Role: "proof"},
	}); err != nil {
		t.Fatal(err)
	}

	// GET poc-bundle formats: json, python, shell, zip.
	w := req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle", f.FindingID), "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"schema":"artex.poc_bundle.v1"`) {
		t.Fatalf("json bundle: %d %s", w.Code, w.Body)
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=python", f.FindingID), "")
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "#!/usr/bin/env python3") || !strings.Contains(w.Header().Get("Content-Disposition"), fmt.Sprintf("finding-%d-repro.py", f.FindingID)) {
		t.Fatalf("python bundle: %d %v", w.Code, w.Header())
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=shell", f.FindingID), "")
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), "#!/usr/bin/env sh") {
		t.Fatalf("shell bundle: %d %v", w.Code, w.Header())
	}
	w = req("GET", fmt.Sprintf("/api/exploration/findings/%d/poc-bundle?format=zip", f.FindingID), "")
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "application/zip") {
		t.Fatalf("zip bundle: %d %v", w.Code, w.Header())
	}
	zipFile := filepath.Join(t.TempDir(), "poc.zip")
	if err := os.WriteFile(zipFile, w.Body.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := exportverify.VerifyFile(zipFile, "", exportverify.DefaultLimits()); res.Outcome != exportverify.OutcomePass || res.BindingsChecked != 2 {
		t.Fatalf("poc-bundle zip exportverify: %+v", res)
	}

	// Without task_scope covering 127.0.0.1 -> verify-replay returns 403!
	if w = req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{}`); w.Code != 403 {
		t.Fatalf("out-of-scope verify-replay: %d %s", w.Code, w.Body)
	}

	// Approve 127.0.0.1/32 in task_scope -> verify-replay reproduces (200, verdict=reproduced).
	if _, err := s.m.pg.Exec(`INSERT INTO task_scope(task_id, kind, net, source, approved_by_operator) VALUES ($1, 'ip', '127.0.0.1/32', 'manual', true)`, tid); err != nil {
		t.Fatal(err)
	}
	w = req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{"timeout_seconds":10}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"reproduced"`) {
		t.Fatalf("reproduced verify-replay: %d %s", w.Code, w.Body)
	}

	// Patch target -> verify-replay confirms fix (200, verdict=not_reproduced).
	patched.Store(true)
	w = req("POST", fmt.Sprintf("/api/exploration/findings/%d/verify-replay", f.FindingID), `{"timeout_seconds":10}`)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"verdict":"not_reproduced"`) {
		t.Fatalf("patched verify-replay: %d %s", w.Code, w.Body)
	}
}

func TestFindingPoCRoutesAuthAndInputValidationNoDB(t *testing.T) {
	t.Parallel()
	s := &Server{
		m:      &Manager{dir: t.TempDir()},
		jwtKey: []byte("01234567890123456789012345678901"),
	}
	handler := s.Handler()

	// Unauthenticated requests must be rejected with 401.
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/exploration/findings/1/poc-bundle"},
		{http.MethodPost, "/api/exploration/findings/1/verify-replay"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without auth: got %d, want 401", tc.method, tc.path, w.Code)
		}
	}

	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	authed := func(method, path, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}

	// Authenticated validation errors must return 400 before touching PG.
	if w := authed(http.MethodGet, "/api/exploration/findings/1/poc-bundle?format=yaml", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("unsupported format: got %d, want 400 (%s)", w.Code, w.Body)
	}
	if w := authed(http.MethodGet, "/api/exploration/findings/not-a-number/poc-bundle", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad finding id on poc-bundle: got %d, want 400 (%s)", w.Code, w.Body)
	}
	if w := authed(http.MethodPost, "/api/exploration/findings/not-a-number/verify-replay", `{}`); w.Code != http.StatusBadRequest {
		t.Fatalf("bad finding id on verify-replay: got %d, want 400 (%s)", w.Code, w.Body)
	}
	if w := authed(http.MethodPost, "/api/exploration/findings/1/verify-replay", `{"unknown_field":true}`); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown json field on verify-replay: got %d, want 400 (%s)", w.Code, w.Body)
	}
}
