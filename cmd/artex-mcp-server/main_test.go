package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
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
		case r.Method == http.MethodPost && r.URL.Path == "/api/exploration/findings/9/retests":
			_, _ = w.Write([]byte(`{"retest":{"id":4,"status":"running"}}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/exploration/findings/9":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("bad patch finding body: %v", err)
			}
			if len(body) != 1 || body["status"] != "risk_accepted" {
				t.Errorf("unexpected patch finding payload: %#v", body)
			}
			_, _ = w.Write([]byte(`{"id":"9","finding_id":"9","status":"risk_accepted"}`))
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
		`{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"artex_set_finding_status","arguments":{"finding_id":"9","status":"risk_accepted"}}}`,
		`{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"artex_get_task","arguments":{"task_id":"../etc/passwd"}}}`,
		`{"jsonrpc":"2.0","id":11,"method":"unknown/method"}`,
		`{not-valid-json`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.serve(context.Background(), strings.NewReader(requests), &out); err != nil {
		t.Fatalf("serve failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	// 13 input lines minus 1 notification = 12 responses.
	if len(lines) != 12 {
		t.Fatalf("got %d responses, want 12:\n%s", len(lines), out.String())
	}

	// Verify initialize.
	if !strings.Contains(lines[0], `"protocolVersion":"2024-11-05"`) {
		t.Errorf("bad initialize response: %s", lines[0])
	}
	// Verify tools/list exposes read/operator tools and never exposes approval bypass.
	if !strings.Contains(lines[2], `"artex_get_task_frontier"`) || !strings.Contains(lines[2], `"artex_set_finding_status"`) || strings.Contains(lines[2], `"decide_approval"`) {
		t.Errorf("unexpected tools/list: %s", lines[2])
	}
	// Verify artex_set_finding_status returned updated finding JSON without error.
	if strings.Contains(lines[8], `"isError":true`) || !strings.Contains(lines[8], `\"risk_accepted\"`) {
		t.Errorf("unexpected artex_set_finding_status response: %s", lines[8])
	}
	// Verify path traversal task_id was rejected with isError:true and never hit HTTP server.
	if !strings.Contains(lines[9], `"isError":true`) || !strings.Contains(lines[9], "positive integer") {
		t.Errorf("expected invalid task_id error, got %s", lines[9])
	}
	// Verify unknown method (-32601) and parse error (-32700).
	if !strings.Contains(lines[10], `-32601`) {
		t.Errorf("expected -32601, got %s", lines[10])
	}
	if !strings.Contains(lines[11], `-32700`) {
		t.Errorf("expected -32700, got %s", lines[11])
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
		"PATCH /api/exploration/findings/9",
	}
	if strings.Join(seenPaths, "|") != strings.Join(wantPaths, "|") {
		t.Fatalf("seen paths = %#v, want %#v", seenPaths, wantPaths)
	}
}

func TestSetFindingStatusToolSchemaAndValidation(t *testing.T) {
	t.Parallel()

	t.Run("schema matches valid statuses and operator annotations", func(t *testing.T) {
		t.Parallel()
		client, err := newAPIClient("http://127.0.0.1:8787", "tok")
		if err != nil {
			t.Fatal(err)
		}
		srv := newMCPServer(client)
		var tool *mcpTool
		for i := range srv.tools {
			if srv.tools[i].Name == "artex_set_finding_status" {
				tool = &srv.tools[i]
				break
			}
		}
		if tool == nil {
			t.Fatal("artex_set_finding_status missing from tools list")
		}
		if tool.Annotations.ReadOnlyHint || tool.Annotations.DestructiveHint {
			t.Fatalf("unexpected annotations: %+v", tool.Annotations)
		}
		props, ok := tool.InputSchema["properties"].(map[string]any)
		if !ok {
			t.Fatalf("schema properties missing: %#v", tool.InputSchema)
		}
		statusProp, ok := props["status"].(map[string]any)
		if !ok {
			t.Fatalf("status property missing: %#v", props)
		}
		enumVals, ok := statusProp["enum"].([]string)
		if !ok || !slices.Equal(enumVals, validFindingStatuses) {
			t.Fatalf("status enum = %#v, want %#v", statusProp["enum"], validFindingStatuses)
		}
		req, ok := tool.InputSchema["required"].([]string)
		if !ok || !slices.Equal(req, []string{"finding_id", "status"}) {
			t.Fatalf("required = %#v, want [finding_id status]", tool.InputSchema["required"])
		}
		if addl, ok := tool.InputSchema["additionalProperties"].(bool); !ok || addl {
			t.Fatalf("additionalProperties = %#v, want false", tool.InputSchema["additionalProperties"])
		}
	})

	t.Run("all valid statuses issue PATCH with exact payload", func(t *testing.T) {
		t.Parallel()
		for _, st := range validFindingStatuses {
			t.Run(st, func(t *testing.T) {
				t.Parallel()
				var calls atomic.Int32
				var gotStatus string
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					if r.Method != http.MethodPatch || r.URL.Path != "/api/exploration/findings/42" {
						t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
					}
					var body map[string]any
					if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
						t.Errorf("decode body: %v", err)
					}
					if len(body) != 1 {
						t.Errorf("expected 1 body key, got %#v", body)
					}
					gotStatus, _ = body["status"].(string)
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"finding_id":"42","status":"` + gotStatus + `"}`))
				}))
				defer ts.Close()

				client, err := newAPIClient(ts.URL, "tok")
				if err != nil {
					t.Fatal(err)
				}
				srv := newMCPServer(client)
				rawArgs, err := json.Marshal(map[string]any{"finding_id": "42", "status": st})
				if err != nil {
					t.Fatal(err)
				}
				out, err := srv.callTool(context.Background(), "artex_set_finding_status", rawArgs)
				if err != nil {
					t.Fatalf("callTool(%q) unexpected error: %v", st, err)
				}
				if calls.Load() != 1 || gotStatus != st {
					t.Fatalf("calls=%d gotStatus=%q, want calls=1 status=%q", calls.Load(), gotStatus, st)
				}
				if !strings.Contains(out, `"`+st+`"`) {
					t.Fatalf("response %q missing status %q", out, st)
				}
			})
		}
	})

	t.Run("invalid arguments rejected client-side without hitting API", func(t *testing.T) {
		t.Parallel()
		var calls atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer ts.Close()

		client, err := newAPIClient(ts.URL, "tok")
		if err != nil {
			t.Fatal(err)
		}
		srv := newMCPServer(client)

		badCases := []struct {
			name    string
			args    string
			wantErr string
		}{
			{name: "empty object", args: `{}`, wantErr: "invalid finding_id"},
			{name: "null arguments", args: `null`, wantErr: "invalid finding_id"},
			{name: "array arguments", args: `[]`, wantErr: "invalid arguments"},
			{name: "null finding_id", args: `{"finding_id":null,"status":"fixed"}`, wantErr: "invalid finding_id"},
			{name: "blank finding_id", args: `{"finding_id":"   ","status":"fixed"}`, wantErr: "positive integer"},
			{name: "zero finding_id", args: `{"finding_id":"0","status":"fixed"}`, wantErr: "positive integer"},
			{name: "negative finding_id", args: `{"finding_id":"-3","status":"fixed"}`, wantErr: "positive integer"},
			{name: "traversal finding_id", args: `{"finding_id":"../9","status":"fixed"}`, wantErr: "positive integer"},
			{name: "numeric finding_id", args: `{"finding_id":9,"status":"fixed"}`, wantErr: "invalid arguments"},
			{name: "missing status", args: `{"finding_id":"9"}`, wantErr: "invalid status"},
			{name: "null status", args: `{"finding_id":"9","status":null}`, wantErr: "invalid status"},
			{name: "empty status", args: `{"finding_id":"9","status":""}`, wantErr: "invalid status"},
			{name: "whitespace status", args: `{"finding_id":"9","status":"   "}`, wantErr: "invalid status"},
			{name: "padded status", args: `{"finding_id":"9","status":" fixed "}`, wantErr: "invalid status"},
			{name: "uppercase status", args: `{"finding_id":"9","status":"FIXED"}`, wantErr: "invalid status"},
			{name: "unknown status", args: `{"finding_id":"9","status":"wont_fix"}`, wantErr: "invalid status"},
			{name: "numeric status", args: `{"finding_id":"9","status":123}`, wantErr: "invalid arguments"},
			{name: "unknown extra field", args: `{"finding_id":"9","status":"fixed","note":"not supported"}`, wantErr: "unknown field"},
			{name: "trailing json", args: `{"finding_id":"9","status":"fixed"}{"extra":1}`, wantErr: "trailing JSON"},
		}
		for _, tc := range badCases {
			_, err := srv.callTool(context.Background(), "artex_set_finding_status", json.RawMessage(tc.args))
			if err == nil {
				t.Errorf("%s: callTool(%s) succeeded, want error containing %q", tc.name, tc.args, tc.wantErr)
				continue
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("%s: err = %q, want substring %q", tc.name, err.Error(), tc.wantErr)
			}
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("HTTP server received %d calls for invalid inputs, want 0", got)
		}
	})

	t.Run("server 404 propagates error and redacts token", func(t *testing.T) {
		t.Parallel()
		const secret = "artex-secret-bearer-token-999"
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"finding not found ` + secret + `"}`))
		}))
		defer ts.Close()

		client, err := newAPIClient(ts.URL, secret)
		if err != nil {
			t.Fatal(err)
		}
		srv := newMCPServer(client)
		_, err = srv.callTool(context.Background(), "artex_set_finding_status", json.RawMessage(`{"finding_id":"9999","status":"fixed"}`))
		if err == nil {
			t.Fatal("expected HTTP 404 error")
		}
		if !strings.Contains(err.Error(), "HTTP 404") {
			t.Fatalf("err = %q, want HTTP 404", err.Error())
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("Bearer token leaked in error: %q", err.Error())
		}
	})
}
