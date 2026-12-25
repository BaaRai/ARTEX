package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestNormalizeCompanyIDs(t *testing.T) {
	t.Parallel()
	maxValid := make([]int64, maxTaskCompanyCount)
	for i := range maxValid {
		maxValid[i] = int64(i + 1)
	}
	tooMany := append(slices.Clone(maxValid), int64(maxTaskCompanyCount+1))
	maxWithTrailingDup := append(slices.Clone(maxValid), int64(1))
	manyDups := make([]int64, maxTaskCompanyCount+5)
	for i := range manyDups {
		manyDups[i] = 7
	}

	tests := []struct {
		name    string
		in      []int64
		want    []int64
		wantErr bool
	}{
		{name: "nil", in: nil, want: nil},
		{name: "empty", in: []int64{}, want: nil},
		{name: "dedup preserves order", in: []int64{4, 2, 4, 7, 2}, want: []int64{4, 2, 7}},
		{name: "max unique allowed", in: maxValid, want: maxValid},
		{name: "max unique with trailing duplicate allowed", in: maxWithTrailingDup, want: maxValid},
		{name: "duplicates over raw count allowed", in: manyDups, want: []int64{7}},
		{name: "zero rejected", in: []int64{1, 0}, wantErr: true},
		{name: "negative rejected", in: []int64{-3}, wantErr: true},
		{name: "over max unique rejected", in: tooMany, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := normalizeCompanyIDs(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("normalizeCompanyIDs(%v) = %v, want error", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeCompanyIDs(%v) unexpected error: %v", tc.in, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("normalizeCompanyIDs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestNewAPIClientValidation(t *testing.T) {
	for _, bad := range []string{
		"",
		"   ",
		"file:///etc/passwd",
		"ftp://example.com",
		"http://user:pass@127.0.0.1:8787",
		"not-a-url",
	} {
		if _, err := newAPIClient(bad, "tok"); err == nil {
			t.Errorf("newAPIClient(%q) succeeded, want error", bad)
		}
	}
	c, err := newAPIClient("http://127.0.0.1:8787/", "secret-token")
	if err != nil {
		t.Fatalf("valid URL rejected: %v", err)
	}
	if c.baseURL != "http://127.0.0.1:8787" {
		t.Fatalf("baseURL = %q, want trimmed", c.baseURL)
	}
}

func TestAPIClientRefusesRedirectsAndRedactsToken(t *testing.T) {
	const secret = "artex-jwt-super-secret-value"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/redirect":
			http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
		case "/api/fail":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("echoed " + secret + " postgres://u:pw@db/artex"))
		}
	}))
	defer ts.Close()

	c, err := newAPIClient(ts.URL, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.do(context.Background(), http.MethodGet, "/api/redirect", nil); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal, got %v", err)
	}
	_, err = c.do(context.Background(), http.MethodGet, "/api/fail", nil)
	if err == nil {
		t.Fatal("expected HTTP 500 error")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), ":pw@") {
		t.Fatalf("sensitive secret leaked in error: %v", err)
	}
}

func TestMCPStdioServeFullProtocolAndTools(t *testing.T) {
	const token = "bearer-test-token-123"
	var seenAuth []string
	var seenPaths []string
	var createBodies []map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenPaths = append(seenPaths, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			_, _ = w.Write([]byte(`{"ok":true,"version":"1.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/companies":
			_, _ = w.Write([]byte(`[{"id":1,"name":"home"},{"id":2,"name":"corp"}]`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks":
			_, _ = w.Write([]byte(`{"tasks":[{"id":"12","status":"running"}],"active":"12"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad create body: %v", err)
			}
			createBodies = append(createBodies, body)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"13","status":"queued","task_mode":"coverage"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/12/coverage/frontier":
			_, _ = w.Write([]byte(`{"task_mode":"coverage","open_count":2,"total_count":5}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			_, _ = w.Write([]byte(`{"findings":[{"id":9,"severity":"high"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retest":{"id":4,"status":"running"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not found"}`))
		}
	}))
	defer ts.Close()

	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	requests := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"artex_health","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"artex_list_companies","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"artex_list_tasks","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"artex_list_tasks","arguments":{"company_id":null}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"artex_list_tasks","arguments":{"company_id":"1"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"artex_list_tasks","arguments":{"company_id":""}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"artex_list_tasks","arguments":{"company_id":"   "}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"artex_list_tasks","arguments":{"company_id":"1&admin=true"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","task_mode":"coverage","coverage_profile":"web_api"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","company_ids":[1,2,1]}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","company_ids":[0]}}}`,
		`{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","company_ids":[null]}}}`,
		`{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","company_ids":[1.5]}}}`,
		`{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{"name":"artex_get_task_frontier","arguments":{"task_id":"12","limit":25}}}`,
		`{"jsonrpc":"2.0","id":18,"method":"tools/call","params":{"name":"artex_list_findings","arguments":{"task_id":"12"}}}`,
		`{"jsonrpc":"2.0","id":19,"method":"tools/call","params":{"name":"artex_start_finding_retest","arguments":{"finding_id":"9","notes":"verify fix"}}}`,
		`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"artex_get_task","arguments":{"task_id":"../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":21,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 23 input lines minus 1 notification = 22 responses.
	if len(lines) != 22 {
		t.Fatalf("got %d responses, want 22:\n%s", len(lines), out.String())
	}

	// Verify initialize.
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("bad initialize response: %s", lines[0])
	}
	// Verify tools/list exposes read/operator tools, documents the turbo=true default, omits raw-length maxItems on company_ids, and never exposes approval bypass.
	if !strings.Contains(lines[2], `"artex_get_task_frontier"`) || !strings.Contains(lines[2], `"artex_list_companies"`) || !strings.Contains(lines[2], `turbo=true`) || strings.Contains(lines[2], `"decide_approval"`) || strings.Contains(lines[2], `"maxItems"`) {
		t.Errorf("unexpected tools/list: %s", lines[2])
	}
	// Verify artex_list_companies returned the companies payload.
	if !strings.Contains(lines[4], `home`) || strings.Contains(lines[4], `"isError":true`) {
		t.Errorf("unexpected artex_list_companies response: %s", lines[4])
	}
	// Verify invalid company_id ("", "   ", "1&admin=true") on artex_list_tasks were rejected with isError:true and never hit HTTP server.
	for _, idx := range []int{8, 9, 10} {
		if !strings.Contains(lines[idx], `"isError":true`) || !strings.Contains(lines[idx], "positive integer") {
			t.Errorf("expected invalid company_id error at response %d, got %s", idx, lines[idx])
		}
	}
	// Verify invalid company_ids ([0], [null], [1.5]) were rejected with isError:true and never hit HTTP server.
	for _, idx := range []int{13, 14, 15} {
		if !strings.Contains(lines[idx], `"isError":true`) {
			t.Errorf("expected invalid company_ids error at response %d, got %s", idx, lines[idx])
		}
	}
	// Verify path traversal task_id was rejected with isError:true and never hit HTTP server.
	if !strings.Contains(lines[19], `"isError":true`) || !strings.Contains(lines[19], "positive integer") {
		t.Errorf("expected invalid task_id error, got %s", lines[19])
	}
	// Verify unknown method (-32601) and parse error (-32700).
	if !strings.Contains(lines[20], `-32601`) {
		t.Errorf("expected -32601, got %s", lines[20])
	}
	if !strings.Contains(lines[21], `-32700`) {
		t.Errorf("expected -32700, got %s", lines[21])
	}

	if len(createBodies) != 2 {
		t.Fatalf("got %d POST /api/tasks bodies, want 2", len(createBodies))
	}
	if createBodies[0]["task_mode"] != "coverage" || createBodies[0]["coverage_profile"] != "web_api" {
		t.Errorf("unexpected first create payload: %#v", createBodies[0])
	}
	if _, hasCompanyIDs := createBodies[0]["company_ids"]; hasCompanyIDs {
		t.Errorf("expected company_ids to be omitted when unset, got %#v", createBodies[0]["company_ids"])
	}
	rawIDs, ok := createBodies[1]["company_ids"].([]any)
	if !ok || len(rawIDs) != 2 || rawIDs[0] != float64(1) || rawIDs[1] != float64(2) {
		t.Errorf("unexpected deduplicated company_ids in second create payload: %#v", createBodies[1]["company_ids"])
	}

	for _, auth := range seenAuth {
		if auth != "Bearer "+token {
			t.Errorf("unexpected Authorization header: %q", auth)
		}
	}
	wantPaths := []string{
		"GET /api/health",
		"GET /api/companies",
		"GET /api/tasks",
		"GET /api/tasks",
		"GET /api/tasks?company=1",
		"POST /api/tasks",
		"POST /api/tasks",
		"GET /api/tasks/12/coverage/frontier?limit=25",
		"GET /api/exploration/findings?task=12",
		"POST /api/exploration/findings/9/retests",
	}
	if strings.Join(seenPaths, "|") != strings.Join(wantPaths, "|") {
		t.Fatalf("seen paths = %#v, want %#v", seenPaths, wantPaths)
	}
}
