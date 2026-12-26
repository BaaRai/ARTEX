package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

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
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = append(seenAuth, r.Header.Get("Authorization"))
		seenPaths = append(seenPaths, r.Method+" "+r.URL.RequestURI())
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/health":
			_, _ = w.Write([]byte(`{"ok":true,"version":"1.0"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks":
			_, _ = w.Write([]byte(`{"tasks":[{"id":"12","status":"running"}],"active":"12"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/api/tasks":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad create body: %v", err)
			}
			if body["task_mode"] != "coverage" || body["coverage_profile"] != "web_api" {
				t.Errorf("unexpected create payload: %#v", body)
			}
			_, _ = w.Write([]byte(`{"id":"13","status":"queued","task_mode":"coverage"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/tasks/12/coverage/frontier":
			_, _ = w.Write([]byte(`{"task_mode":"coverage","open_count":2,"total_count":5}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings":
			_, _ = w.Write([]byte(`{"findings":[{"id":9,"severity":"high"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retests":[{"id":4,"finding_id":9,"status":"completed","verdict":"fixed"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/retests/active":
			_, _ = w.Write([]byte(`{"retests":[{"id":5,"finding_id":"9","conversation_id":12,"status":"running"}]}`))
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
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"artex_create_task","arguments":{"description":"target https://app.test","goal":"audit api","task_mode":"coverage","coverage_profile":"web_api"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"artex_get_task_frontier","arguments":{"task_id":"12","limit":25}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"artex_list_findings","arguments":{"task_id":"12"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"artex_start_finding_retest","arguments":{"finding_id":"9","notes":"verify fix"}}}`,
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"artex_list_finding_retests","arguments":{"finding_id":"9"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"artex_list_active_retests","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"artex_get_task","arguments":{"task_id":"../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 14 input lines minus 1 notification = 13 responses.
	if len(lines) != 13 {
		t.Fatalf("got %d responses, want 13:\n%s", len(lines), out.String())
	}

	// Verify initialize.
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("bad initialize response: %s", lines[0])
	}
	// Verify tools/list exposes read/operator tools and never exposes approval bypass.
	if !strings.Contains(lines[2], `"artex_get_task_frontier"`) ||
		!strings.Contains(lines[2], `"artex_list_finding_retests"`) ||
		!strings.Contains(lines[2], `"artex_list_active_retests"`) ||
		strings.Contains(lines[2], `"decide_approval"`) {
		t.Errorf("unexpected tools/list: %s", lines[2])
	}
	// Verify retest list responses return expected JSON without error.
	if strings.Contains(lines[8], `"isError":true`) || !strings.Contains(lines[8], `\"verdict\":\"fixed\"`) {
		t.Errorf("unexpected artex_list_finding_retests response: %s", lines[8])
	}
	if strings.Contains(lines[9], `"isError":true`) || !strings.Contains(lines[9], `\"conversation_id\":12`) {
		t.Errorf("unexpected artex_list_active_retests response: %s", lines[9])
	}
	// Verify path traversal task_id was rejected with isError:true and never hit HTTP server.
	if !strings.Contains(lines[10], `"isError":true`) || !strings.Contains(lines[10], "positive integer") {
		t.Errorf("expected invalid task_id error, got %s", lines[10])
	}
	// Verify unknown method (-32601) and parse error (-32700).
	if !strings.Contains(lines[11], `-32601`) {
		t.Errorf("expected -32601, got %s", lines[11])
	}
	if !strings.Contains(lines[12], `-32700`) {
		t.Errorf("expected -32700, got %s", lines[12])
	}

	for _, auth := range seenAuth {
		if auth != "Bearer "+token {
			t.Errorf("unexpected Authorization header: %q", auth)
		}
	}
	wantPaths := []string{
		"GET /api/health",
		"POST /api/tasks",
		"GET /api/tasks/12/coverage/frontier?limit=25",
		"GET /api/exploration/findings?task=12",
		"POST /api/exploration/findings/9/retests",
		"GET /api/exploration/findings/9/retests",
		"GET /api/exploration/findings/retests/active",
	}
	if strings.Join(seenPaths, "|") != strings.Join(wantPaths, "|") {
		t.Fatalf("seen paths = %#v, want %#v", seenPaths, wantPaths)
	}
}

func TestFindingRetestListToolsSchemaAndValidation(t *testing.T) {
	t.Parallel()
	const token = "retest-list-secret-token"
	var (
		mu         sync.Mutex
		httpCalls  int
		lastMethod string
		lastPath   string
	)
	resetRecorded := func() {
		mu.Lock()
		httpCalls = 0
		lastMethod = ""
		lastPath = ""
		mu.Unlock()
	}
	snapshotRecorded := func() (int, string, string) {
		mu.Lock()
		defer mu.Unlock()
		return httpCalls, lastMethod, lastPath
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		httpCalls++
		lastMethod = r.Method
		lastPath = r.URL.RequestURI()
		mu.Unlock()
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("Authorization = %q, want Bearer token", got)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retests":[{"id":4,"finding_id":9,"status":"completed","verdict":"fixed"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/42/retests":
			_, _ = w.Write([]byte(`{"retests":[]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/404/retests":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"finding not found ` + token + `"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/exploration/findings/retests/active":
			_, _ = w.Write([]byte(`{"retests":[{"id":7,"finding_id":"9","conversation_id":21,"status":"pending"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"unexpected path"}`))
		}
	}))
	defer ts.Close()

	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	// Verify tool definitions, read-only annotations, and strict schemas.
	listResp := srv.handleRequest(context.Background(), rpcRequest{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "tools/list",
	})
	if listResp == nil || listResp.Error != nil {
		t.Fatalf("tools/list failed: %+v", listResp)
	}
	rawList, err := json.Marshal(listResp.Result)
	if err != nil {
		t.Fatal(err)
	}
	var listed struct {
		Tools []mcpTool `json:"tools"`
	}
	if err := json.Unmarshal(rawList, &listed); err != nil {
		t.Fatal(err)
	}
	byName := make(map[string]mcpTool, len(listed.Tools))
	for _, tool := range listed.Tools {
		byName[tool.Name] = tool
	}

	listTool, ok := byName["artex_list_finding_retests"]
	if !ok {
		t.Fatal("artex_list_finding_retests missing from tools/list")
	}
	if !listTool.Annotations.ReadOnlyHint || listTool.Annotations.DestructiveHint {
		t.Errorf("artex_list_finding_retests annotations = %+v, want readOnly=true destructive=false", listTool.Annotations)
	}
	if listTool.InputSchema["additionalProperties"] != false {
		t.Errorf("artex_list_finding_retests additionalProperties = %v, want false", listTool.InputSchema["additionalProperties"])
	}
	reqAny, _ := listTool.InputSchema["required"].([]any)
	if len(reqAny) != 1 || reqAny[0] != "finding_id" {
		t.Errorf("artex_list_finding_retests required = %#v, want [finding_id]", reqAny)
	}
	props, _ := listTool.InputSchema["properties"].(map[string]any)
	fidProp, _ := props["finding_id"].(map[string]any)
	if fidProp["type"] != "string" {
		t.Errorf("artex_list_finding_retests finding_id.type = %v, want string", fidProp["type"])
	}

	activeTool, ok := byName["artex_list_active_retests"]
	if !ok {
		t.Fatal("artex_list_active_retests missing from tools/list")
	}
	if !activeTool.Annotations.ReadOnlyHint || activeTool.Annotations.DestructiveHint {
		t.Errorf("artex_list_active_retests annotations = %+v, want readOnly=true destructive=false", activeTool.Annotations)
	}
	if activeTool.InputSchema["additionalProperties"] != false {
		t.Errorf("artex_list_active_retests additionalProperties = %v, want false", activeTool.InputSchema["additionalProperties"])
	}
	if _, hasReq := activeTool.InputSchema["required"]; hasReq {
		t.Errorf("artex_list_active_retests should have no required fields, got %#v", activeTool.InputSchema["required"])
	}
	activeProps, _ := activeTool.InputSchema["properties"].(map[string]any)
	if len(activeProps) != 0 {
		t.Errorf("artex_list_active_retests properties = %#v, want empty", activeProps)
	}

	// Positive cases for artex_list_finding_retests.
	for _, tc := range []struct {
		name     string
		args     string
		wantPath string
		wantBody string
	}{
		{"plain_id", `{"finding_id":"9"}`, "/api/exploration/findings/9/retests", `"verdict":"fixed"`},
		{"trimmed_leading_zero", `{"finding_id":" 042 "}`, "/api/exploration/findings/42/retests", `{"retests":[]}`},
	} {
		t.Run("list_"+tc.name, func(t *testing.T) {
			resetRecorded()
			out, err := srv.callTool(context.Background(), "artex_list_finding_retests", json.RawMessage(tc.args))
			if err != nil {
				t.Fatalf("callTool(%s) unexpected error: %v", tc.args, err)
			}
			calls, method, path := snapshotRecorded()
			if calls != 1 || method != http.MethodGet || path != tc.wantPath {
				t.Fatalf("got calls=%d %s %s, want 1 GET %s", calls, method, path, tc.wantPath)
			}
			if !strings.Contains(out, tc.wantBody) {
				t.Errorf("output = %q, want substring %q", out, tc.wantBody)
			}
		})
	}

	// Positive cases for artex_list_active_retests (omitted arguments normalize to {}).
	for _, tc := range []struct {
		name string
		args json.RawMessage
	}{
		{"empty_object", json.RawMessage(`{}`)},
		{"omitted_args", nil},
	} {
		t.Run("active_"+tc.name, func(t *testing.T) {
			resetRecorded()
			out, err := srv.callTool(context.Background(), "artex_list_active_retests", tc.args)
			if err != nil {
				t.Fatalf("callTool(%q) unexpected error: %v", string(tc.args), err)
			}
			calls, method, path := snapshotRecorded()
			if calls != 1 || method != http.MethodGet || path != "/api/exploration/findings/retests/active" {
				t.Fatalf("got calls=%d %s %s, want 1 GET /api/exploration/findings/retests/active", calls, method, path)
			}
			if !strings.Contains(out, `"conversation_id":21`) {
				t.Errorf("unexpected output: %s", out)
			}
		})
	}

	// Client-side invalid arguments must be rejected with zero HTTP requests.
	invalidCases := []struct {
		name    string
		tool    string
		args    json.RawMessage
		wantErr string
	}{
		{"list_omitted_args", "artex_list_finding_retests", nil, "positive integer"},
		{"list_empty_object", "artex_list_finding_retests", json.RawMessage(`{}`), "positive integer"},
		{"list_null_args", "artex_list_finding_retests", json.RawMessage(`null`), "expected JSON object"},
		{"list_null_id", "artex_list_finding_retests", json.RawMessage(`{"finding_id":null}`), "positive integer"},
		{"list_empty_id", "artex_list_finding_retests", json.RawMessage(`{"finding_id":""}`), "positive integer"},
		{"list_whitespace_id", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"   "}`), "positive integer"},
		{"list_zero_id", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"0"}`), "positive integer"},
		{"list_negative_id", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"-5"}`), "positive integer"},
		{"list_non_numeric_id", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"abc"}`), "positive integer"},
		{"list_path_traversal", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"../active"}`), "positive integer"},
		{"list_path_segment", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9/retests"}`), "positive integer"},
		{"list_query_injection", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9?x=1"}`), "positive integer"},
		{"list_int64_overflow", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"99999999999999999999"}`), "positive integer"},
		{"list_numeric_type", "artex_list_finding_retests", json.RawMessage(`{"finding_id":9}`), "invalid arguments"},
		{"list_uppercase_key", "artex_list_finding_retests", json.RawMessage(`{"FINDING_ID":"9"}`), "unknown field"},
		{"list_unicode_uppercase_key", "artex_list_finding_retests", json.RawMessage(`{"\u0046INDING_ID":"9"}`), "unknown field"},
		{"list_mixedcase_override", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9","FINDING_ID":"42"}`), "unknown field"},
		{"list_duplicate_key", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9","finding_id":"42"}`), "duplicate field"},
		{"list_unicode_duplicate_key", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9","\u0066inding_id":"42"}`), "duplicate field"},
		{"list_unknown_field", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9","task_id":"1"}`), "unknown field"},
		{"list_trailing_json", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9"}{"finding_id":"9"}`), "trailing JSON"},
		{"list_trailing_null", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9"} null`), "trailing JSON"},
		{"list_malformed_open_brace", "artex_list_finding_retests", json.RawMessage(`{`), "invalid arguments"},
		{"list_malformed_missing_val", "artex_list_finding_retests", json.RawMessage(`{"finding_id":}`), "invalid arguments"},
		{"list_malformed_trailing_comma", "artex_list_finding_retests", json.RawMessage(`{"finding_id":"9",}`), "invalid arguments"},
		{"list_array_args", "artex_list_finding_retests", json.RawMessage(`[]`), "expected JSON object"},
		{"active_null_args", "artex_list_active_retests", json.RawMessage(`null`), "expected JSON object"},
		{"active_bool_args", "artex_list_active_retests", json.RawMessage(`false`), "expected JSON object"},
		{"active_unknown_task_id", "artex_list_active_retests", json.RawMessage(`{"task_id":"1"}`), "unknown field"},
		{"active_unknown_finding_id", "artex_list_active_retests", json.RawMessage(`{"finding_id":"9"}`), "unknown field"},
		{"active_array_args", "artex_list_active_retests", json.RawMessage(`[]`), "expected JSON object"},
		{"active_string_args", "artex_list_active_retests", json.RawMessage(`"active"`), "expected JSON object"},
		{"active_number_args", "artex_list_active_retests", json.RawMessage(`123`), "expected JSON object"},
		{"active_trailing_json", "artex_list_active_retests", json.RawMessage(`{}{}`), "trailing JSON"},
		{"active_trailing_comma", "artex_list_active_retests", json.RawMessage(`{} ,`), "trailing JSON"},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			resetRecorded()
			_, err := srv.callTool(context.Background(), tc.tool, tc.args)
			if err == nil {
				t.Fatalf("%s(%s) succeeded, want error containing %q", tc.tool, string(tc.args), tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s(%s) error = %q, want substring %q", tc.tool, string(tc.args), err.Error(), tc.wantErr)
			}
			if calls, _, _ := snapshotRecorded(); calls != 0 {
				t.Errorf("%s(%s) made %d HTTP calls, want 0", tc.tool, string(tc.args), calls)
			}
		})
	}

	// End-to-end JSON-RPC serve checks: omitted "arguments" stays valid for
	// artex_list_active_retests while explicit "arguments": null is rejected on both tools.
	for _, tc := range []struct {
		name      string
		reqLine   string
		wantErr   bool
		wantSub   string
		wantCalls int
	}{
		{
			name:      "serve_active_omitted_arguments",
			reqLine:   `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"artex_list_active_retests"}}`,
			wantErr:   false,
			wantSub:   `"conversation_id":21`,
			wantCalls: 1,
		},
		{
			name:      "serve_active_explicit_null_arguments",
			reqLine:   `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"artex_list_active_retests","arguments":null}}`,
			wantErr:   true,
			wantSub:   "expected JSON object",
			wantCalls: 0,
		},
		{
			name:      "serve_list_explicit_null_arguments",
			reqLine:   `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"artex_list_finding_retests","arguments":null}}`,
			wantErr:   true,
			wantSub:   "expected JSON object",
			wantCalls: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetRecorded()
			var out bytes.Buffer
			if err := srv.serve(context.Background(), strings.NewReader(tc.reqLine+"\n"), &out); err != nil {
				t.Fatalf("serve failed: %v", err)
			}
			var env struct {
				Result struct {
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
					IsError bool `json:"isError"`
				} `json:"result"`
				Error *rpcError `json:"error"`
			}
			if err := json.Unmarshal(out.Bytes(), &env); err != nil {
				t.Fatalf("unmarshal RPC response: %v (raw=%s)", err, out.String())
			}
			if env.Error != nil || len(env.Result.Content) == 0 {
				t.Fatalf("unexpected RPC envelope: %s", out.String())
			}
			if env.Result.IsError != tc.wantErr {
				t.Fatalf("isError = %v, want %v (text=%q)", env.Result.IsError, tc.wantErr, env.Result.Content[0].Text)
			}
			if !strings.Contains(env.Result.Content[0].Text, tc.wantSub) {
				t.Fatalf("text = %q, want substring %q", env.Result.Content[0].Text, tc.wantSub)
			}
			if calls, _, _ := snapshotRecorded(); calls != tc.wantCalls {
				t.Fatalf("httpCalls = %d, want %d", calls, tc.wantCalls)
			}
		})
	}

	// HTTP 404 propagates and redacts Bearer token.
	resetRecorded()
	_, err = srv.callTool(context.Background(), "artex_list_finding_retests", json.RawMessage(`{"finding_id":"404"}`))
	if err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Fatalf("404 error = %v, want HTTP 404", err)
	}
	if strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("404 error must redact token with [REDACTED]: %v", err)
	}
	if calls, _, _ := snapshotRecorded(); calls != 1 {
		t.Fatalf("404 httpCalls = %d, want 1", calls)
	}

	// HTTP 500 on active retests propagates and redacts Bearer token.
	errTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"boom ` + token + `"}`))
	}))
	defer errTS.Close()
	errClient, err := newAPIClient(errTS.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	errSrv := newMCPServer(errClient)
	_, err = errSrv.callTool(context.Background(), "artex_list_active_retests", json.RawMessage(`{}`))
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("500 error = %v, want HTTP 500", err)
	}
	if strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "[REDACTED]") {
		t.Fatalf("500 error must redact token with [REDACTED]: %v", err)
	}
}

func TestFindingRetestListToolsTruncationReturnsError(t *testing.T) {
	t.Parallel()
	const token = "retest-trunc-token"

	makePayload := func(totalLen int) []byte {
		prefix := `{"retests":[{"id":1,"evidence":"`
		suffix := `"}]}`
		padLen := totalLen - len(prefix) - len(suffix)
		if padLen < 0 {
			t.Fatalf("totalLen %d too small", totalLen)
		}
		return []byte(prefix + strings.Repeat("a", padLen) + suffix)
	}
	exactPayload := makePayload(maxHTTPBodyBytes)
	overPayload := makePayload(maxHTTPBodyBytes + 1)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/exploration/findings/1/retests":
			_, _ = w.Write(exactPayload)
		case "/api/exploration/findings/2/retests":
			_, _ = w.Write(overPayload)
		case "/api/exploration/findings/3/retests":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("boom " + token + " " + strings.Repeat("x", maxHTTPBodyBytes)))
		case "/api/exploration/findings/4/retests":
			w.Header().Set("Location", "http://evil.invalid/steal")
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write(overPayload)
		case "/api/exploration/findings/retests/active":
			_, _ = w.Write(overPayload)
		case "/api/health":
			_, _ = w.Write(overPayload)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	client, err := newAPIClient(ts.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := newMCPServer(client)

	invoke := func(name string, args string) (string, bool) {
		t.Helper()
		req := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `}}` + "\n"
		var out bytes.Buffer
		if err := srv.serve(context.Background(), strings.NewReader(req), &out); err != nil {
			t.Fatalf("serve %s: %v", name, err)
		}
		var env struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
			Error *rpcError `json:"error"`
		}
		if err := json.Unmarshal(out.Bytes(), &env); err != nil {
			t.Fatalf("unmarshal response for %s: %v", name, err)
		}
		if env.Error != nil || len(env.Result.Content) == 0 {
			t.Fatalf("unexpected RPC envelope for %s: %s", name, out.String())
		}
		return env.Result.Content[0].Text, env.Result.IsError
	}

	// Exactly 512 KiB succeeds and preserves valid JSON.
	text, isErr := invoke("artex_list_finding_retests", `{"finding_id":"1"}`)
	if isErr {
		t.Fatalf("exact 512 KiB history returned isError=true: %s", text)
	}
	if len(text) != maxHTTPBodyBytes || !json.Valid([]byte(text)) {
		t.Fatalf("exact 512 KiB history len=%d valid=%v, want %d valid JSON", len(text), json.Valid([]byte(text)), maxHTTPBodyBytes)
	}

	// 512 KiB + 1 byte returns isError=true instead of cut-off JSON for both retest list tools.
	text, isErr = invoke("artex_list_finding_retests", `{"finding_id":"2"}`)
	if !isErr || !strings.Contains(text, "512 KiB") || !strings.Contains(text, "truncated") {
		t.Fatalf("oversized history got isErr=%v text=%q, want isErr=true mentioning 512 KiB truncated", isErr, text)
	}
	text, isErr = invoke("artex_list_active_retests", `{}`)
	if !isErr || !strings.Contains(text, "512 KiB") || !strings.Contains(text, "truncated") {
		t.Fatalf("oversized active retests got isErr=%v text=%q, want isErr=true mentioning 512 KiB truncated", isErr, text)
	}

	// Oversized non-2xx responses must report HTTP status/redirect (with token redaction),
	// never a misleading truncation error.
	text, isErr = invoke("artex_list_finding_retests", `{"finding_id":"3"}`)
	if !isErr || !strings.Contains(text, "HTTP 500") || !strings.Contains(text, "[REDACTED]") || strings.Contains(text, token) || strings.Contains(text, "truncated") {
		t.Fatalf("oversized 500 got isErr=%v text=%q, want HTTP 500 with [REDACTED] and no truncation error", isErr, text)
	}
	text, isErr = invoke("artex_list_finding_retests", `{"finding_id":"4"}`)
	if !isErr || !strings.Contains(text, "redirect") || strings.Contains(text, "truncated") {
		t.Fatalf("oversized 302 got isErr=%v text=%q, want redirect refusal and no truncation error", isErr, text)
	}

	// Existing tools using apiClient.do keep the 512 KiB cap + truncation marker unchanged.
	text, isErr = invoke("artex_health", `{}`)
	if isErr || !strings.HasSuffix(text, "\n[response truncated at 512 KiB]") {
		t.Fatalf("existing route behavior changed: isErr=%v suffix=%q", isErr, text[max(0, len(text)-40):])
	}
}
