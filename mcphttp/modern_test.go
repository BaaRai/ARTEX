package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type eraReq struct {
	method  string
	header  http.Header
	params  json.RawMessage
	httpVer string
}

// eraServer is a configurable MCP Streamable HTTP server of one protocol era.
//
//	modern:      only 2026-07-28; initialize is refused with a non-modern 400 error
//	dual:        serves both, selecting by how the client opens
//	legacy404 / legacy200 / legacy400: legacy-only; the modern probe fails as a 404 text body,
//	             a 200 JSON-RPC -32601, or a 400 HTML page respectively
type eraServer struct {
	srv  *httptest.Server
	kind string

	mu      sync.Mutex
	reqs    []eraReq
	listTTL string // raw ttlMs member for tools/list, e.g. `,"ttlMs":50`
	tools   string // raw tools array for tools/list
	// override lets a test replace the answer to one modern method: (status, body) or ok=false
	override func(method string, h http.Header) (status int, body string, ok bool)
}

func (e *eraServer) count(method string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, r := range e.reqs {
		if r.method == method {
			n++
		}
	}
	return n
}

func (e *eraServer) last(method string) *eraReq {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := len(e.reqs) - 1; i >= 0; i-- {
		if e.reqs[i].method == method {
			r := e.reqs[i]
			return &r
		}
	}
	return nil
}

const defaultEraTools = `[{"name":"echo","description":"d","inputSchema":{"type":"object"}}]`

func newEraServer(t *testing.T, kind string) *eraServer {
	t.Helper()
	e := &eraServer{kind: kind, tools: defaultEraTools}
	modernOK := kind == "modern" || kind == "dual"
	legacyOK := kind != "modern"
	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			e.mu.Lock()
			e.reqs = append(e.reqs, eraReq{method: "DELETE", header: r.Header.Clone()})
			e.mu.Unlock()
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		e.mu.Lock()
		e.reqs = append(e.reqs, eraReq{method: req.Method, header: r.Header.Clone(), params: req.Params})
		over, tools, ttl := e.override, e.tools, e.listTTL
		e.mu.Unlock()
		reply := func(result string) {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, result)
		}
		fail := func(status, code int, msg, data string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			if data == "" {
				data = "null"
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":%d,"message":%q,"data":%s}}`, req.ID, code, msg, data)
		}
		var meta struct {
			Meta map[string]json.RawMessage `json:"_meta"`
			Name string                     `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &meta)
		isModern := meta.Meta["io.modelcontextprotocol/protocolVersion"] != nil
		if isModern {
			if !modernOK {
				switch kind {
				case "legacy404":
					http.Error(w, "not found", http.StatusNotFound)
				case "legacy200":
					fail(200, -32601, "Method not found", "")
				default:
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusBadRequest)
					fmt.Fprint(w, "<html>bad request</html>")
				}
				return
			}
			if over != nil {
				if st, body, ok := over(req.Method, r.Header); ok {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(st)
					fmt.Fprint(w, body)
					return
				}
			}
			var want string
			_ = json.Unmarshal(meta.Meta["io.modelcontextprotocol/protocolVersion"], &want)
			if r.Header.Get("MCP-Protocol-Version") != want || r.Header.Get("Mcp-Method") != req.Method ||
				(req.Method == "tools/call" && r.Header.Get("Mcp-Name") != meta.Name && !strings.HasPrefix(r.Header.Get("Mcp-Name"), "=?base64?")) {
				fail(400, -32020, "Header mismatch", "")
				return
			}
			switch req.Method {
			case "server/discover":
				reply(`{"resultType":"complete","supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}`)
			case "tools/list":
				reply(`{"resultType":"complete","tools":` + tools + ttl + `}`)
			case "tools/call":
				reply(`{"resultType":"complete","content":[{"type":"text","text":"modern-ok"}]}`)
			default:
				fail(404, -32601, "Method not found", "")
			}
			return
		}
		if req.Method == "initialize" && !legacyOK {
			fail(400, -32600, "initialize is not supported; this server supports protocol version 2026-07-28", "")
			return
		}
		if !legacyOK {
			fail(400, -32020, "missing metadata", "")
			return
		}
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "legacy-sess")
			reply(`{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}`)
		case "tools/list":
			reply(`{"tools":` + defaultEraTools + `}`)
		case "tools/call":
			reply(`{"content":[{"type":"text","text":"legacy-ok"}]}`)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(e.srv.Close)
	return e
}

func connectEra(t *testing.T, e *eraServer, profile string, headers map[string]string) (*Client, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := NewWithProfile(ctx, "s", e.srv.URL, headers, false, 5, profile)
	if err == nil {
		t.Cleanup(func() { _ = c.Close() })
	}
	return c, err
}

// TestCompatibilityMatrix is the executable form of the matrix in docs/mcp-remote-clients.md
// (Streamable HTTP rows): every server era against every client profile.
func TestCompatibilityMatrix(t *testing.T) {
	const modern, legacy, fail = "modern", "legacy", "error"
	matrix := []struct {
		server string
		want   map[string]string // profile -> era or "error"
	}{
		{"modern", map[string]string{ProfileAuto: modern, ProfileLegacy: fail, ProfileModern: modern}},
		{"dual", map[string]string{ProfileAuto: modern, ProfileLegacy: legacy, ProfileModern: modern}},
		{"legacy404", map[string]string{ProfileAuto: legacy, ProfileLegacy: legacy, ProfileModern: fail}},
		{"legacy200", map[string]string{ProfileAuto: legacy, ProfileLegacy: legacy, ProfileModern: fail}},
		{"legacy400", map[string]string{ProfileAuto: legacy, ProfileLegacy: legacy, ProfileModern: fail}},
	}
	for _, row := range matrix {
		for profile, want := range row.want {
			t.Run(row.server+"/"+profile, func(t *testing.T) {
				e := newEraServer(t, row.server)
				c, err := connectEra(t, e, profile, nil)
				if want == fail {
					if err == nil {
						t.Fatalf("connected as %s, want an error", c.era)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if c.era != want {
					t.Fatalf("era = %q, want %q", c.era, want)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				if tools, err := c.Tools(ctx); err != nil || len(tools) != 1 {
					t.Fatalf("Tools() = %v, %v", tools, err)
				}
				if got, err := c.Call(ctx, "echo", nil); err != nil || got != want+"-ok" {
					t.Fatalf("Call() = %q, %v", got, err)
				}
				// era-scoped lifecycle: only legacy handshakes, holds a session and cleans it up
				_ = c.Close()
				if want == modern && (e.count("initialize") != 0 || e.count("notifications/initialized") != 0 || e.count("DELETE") != 0) {
					t.Fatalf("legacy lifecycle leaked into modern: init=%d initialized=%d delete=%d",
						e.count("initialize"), e.count("notifications/initialized"), e.count("DELETE"))
				}
				if want == legacy && row.server != "modern" && e.count("DELETE") != 1 {
					t.Fatalf("legacy session was not cleaned up: %d DELETEs", e.count("DELETE"))
				}
			})
		}
	}
}

func TestModernRequestFraming(t *testing.T) {
	e := newEraServer(t, "modern")
	c, err := connectEra(t, e, ProfileModern, map[string]string{"Mcp-Session-Id": "evil", "mcp-method": "evil", "X-Api-Key": "k"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(ctx, "echo", map[string]any{"a": 1}); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"server/discover", "tools/list", "tools/call"} {
		r := e.last(m)
		if r == nil {
			t.Fatalf("%s not sent", m)
		}
		if r.header.Get("MCP-Protocol-Version") != "2026-07-28" || r.header.Get("Mcp-Method") != m {
			t.Errorf("%s headers: version %q method %q", m, r.header.Get("MCP-Protocol-Version"), r.header.Get("Mcp-Method"))
		}
		if r.header.Get("Mcp-Session-Id") != "" {
			t.Errorf("%s sent a session id", m)
		}
		if r.header.Get("X-Api-Key") != "k" {
			t.Errorf("%s lost the configured credential header", m)
		}
		var p struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		}
		_ = json.Unmarshal(r.params, &p)
		if string(p.Meta["io.modelcontextprotocol/clientCapabilities"]) != "{}" || p.Meta["io.modelcontextprotocol/protocolVersion"] == nil || p.Meta["io.modelcontextprotocol/clientInfo"] == nil {
			t.Errorf("%s _meta = %v", m, p.Meta)
		}
	}
	if got := e.last("tools/call").header.Get("Mcp-Name"); got != "echo" {
		t.Errorf("Mcp-Name = %q", got)
	}
}

func TestHeaderValueEncoding(t *testing.T) {
	for in, want := range map[string]string{
		"us-west1":           "us-west1",
		"":                   "",
		"Hello, 世界":          "=?base64?SGVsbG8sIOS4lueVjA==?=",
		" padded ":           "=?base64?IHBhZGRlZCA=?=",
		"line1\nline2":       "=?base64?bGluZTEKbGluZTI=?=",
		"=?base64?literal?=": "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?=",
	} {
		if got := headerValue(in); got != want {
			t.Errorf("headerValue(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestModernMirrorsParamHeaders(t *testing.T) {
	e := newEraServer(t, "modern")
	e.tools = `[
	 {"name":"sql","description":"d","inputSchema":{"type":"object","properties":{
	    "region":{"type":"string","x-mcp-header":"Region"},
	    "limit":{"type":"integer","x-mcp-header":"Limit"},
	    "dry":{"type":"boolean","x-mcp-header":"Dry"},
	    "note":{"type":"string","x-mcp-header":"Note"},
	    "q":{"type":"string"}}}},
	 {"name":"dup","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"X"},"b":{"type":"string","x-mcp-header":"x"}}}},
	 {"name":"num","inputSchema":{"type":"object","properties":{"a":{"type":"number","x-mcp-header":"N"}}}},
	 {"name":"nested","inputSchema":{"type":"object","properties":{"a":{"type":"array","items":{"type":"string","x-mcp-header":"I"}}}}},
	 {"name":"badname","inputSchema":{"type":"object","properties":{"a":{"type":"string","x-mcp-header":"bad name"}}}},
	 {"name":"ok","inputSchema":{"type":"object"}}]`
	c, err := connectEra(t, e, ProfileModern, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, err := c.Tools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools {
		names = append(names, tl.Name())
	}
	if strings.Join(names, ",") != "mcp__s__sql,mcp__s__ok" {
		t.Fatalf("tools = %v; invalid x-mcp-header tools must be excluded, the rest kept", names)
	}
	args := map[string]any{"region": "us-west1", "limit": 42, "dry": true, "note": "café", "q": "SELECT 1"}
	if _, err := c.Call(ctx, "sql", args); err != nil {
		t.Fatal(err)
	}
	h := e.last("tools/call").header
	for k, want := range map[string]string{"Mcp-Param-Region": "us-west1", "Mcp-Param-Limit": "42", "Mcp-Param-Dry": "true",
		"Mcp-Param-Note": "=?base64?Y2Fmw6k=?=", "Mcp-Name": "sql"} {
		if got := h.Get(k); got != want {
			t.Errorf("%s = %q, want %q", k, got, want)
		}
	}
	if h.Get("Mcp-Param-Q") != "" {
		t.Error("an unannotated parameter was mirrored")
	}
	// null / absent values omit the header
	if _, err := c.Call(ctx, "sql", map[string]any{"region": nil, "q": "x"}); err != nil {
		t.Fatal(err)
	}
	if h = e.last("tools/call").header; h.Get("Mcp-Param-Region") != "" || h.Get("Mcp-Param-Limit") != "" {
		t.Error("headers present for null/absent values")
	}
	// an unsafe integer is refused before anything is sent
	before := e.count("tools/call")
	if _, err := c.Call(ctx, "sql", map[string]any{"limit": int64(1) << 60}); err == nil || e.count("tools/call") != before {
		t.Fatalf("unsafe integer sent: %v", err)
	}
}

func TestModernErrorsAreActionableAndNeverFallBack(t *testing.T) {
	cases := map[string]struct {
		status int
		body   string
		want   string
	}{
		"unsupported version": {400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32022,"message":"Unsupported protocol version","data":{"supported":["2025-11-25","2025-03-26"],"requested":"2026-07-28"}}}`,
			"supports: 2025-11-25, 2025-03-26"},
		"missing capability": {400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32021,"message":"needs sampling"}}`, "capability ARTEX does not implement"},
		"header mismatch":    {400, `{"jsonrpc":"2.0","id":1,"error":{"code":-32020,"message":"Header mismatch"}}`, "headers"},
	}
	for name, tc := range cases {
		e := newEraServer(t, "dual")
		e.override = func(m string, _ http.Header) (int, string, bool) { return tc.status, tc.body, m == "server/discover" }
		_, err := connectEra(t, e, ProfileAuto, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if e.count("initialize") != 0 {
			t.Errorf("%s: fell back to legacy after a recognised modern error", name)
		}
	}
	// a server that discovers fine but not as 2026-07-28, or without tools, is refused (no fallback)
	for name, body := range map[string]string{
		"other versions": `{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2027-01-01"],"capabilities":{"tools":{}}}}`,
		"no tools":       `{"jsonrpc":"2.0","id":1,"result":{"supportedVersions":["2026-07-28"],"capabilities":{}}}`,
	} {
		e := newEraServer(t, "dual")
		e.override = func(m string, _ http.Header) (int, string, bool) { return 200, body, m == "server/discover" }
		if _, err := connectEra(t, e, ProfileAuto, nil); err == nil || e.count("initialize") != 0 {
			t.Errorf("%s: err = %v, initialize sent %d", name, err, e.count("initialize"))
		}
	}
}

func TestAutoDoesNotFallBackOnAmbiguousProbeFailures(t *testing.T) {
	for _, status := range []int{401, 403, 500, 503} {
		e := newEraServer(t, "dual")
		e.override = func(m string, _ http.Header) (int, string, bool) { return status, "nope", m == "server/discover" }
		if _, err := connectEra(t, e, ProfileAuto, nil); err == nil || e.count("initialize") != 0 {
			t.Errorf("status %d: err = %v, initialize sent %d", status, err, e.count("initialize"))
		}
	}
}

func TestModernToolCallIsNeverReplayed(t *testing.T) {
	for name, over := range map[string]func(string, http.Header) (int, string, bool){
		"500": func(m string, _ http.Header) (int, string, bool) { return 500, "boom", m == "tools/call" },
		"header mismatch": func(m string, _ http.Header) (int, string, bool) {
			return 400, `{"jsonrpc":"2.0","id":2,"error":{"code":-32020,"message":"x"}}`, m == "tools/call"
		},
		"unsupported version": func(m string, _ http.Header) (int, string, bool) {
			return 400, `{"jsonrpc":"2.0","id":2,"error":{"code":-32022,"message":"x","data":{"supported":["2025-11-25"]}}}`, m == "tools/call"
		},
	} {
		e := newEraServer(t, "modern")
		c, err := connectEra(t, e, ProfileModern, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.override = over
		e.mu.Unlock()
		if _, err := c.Call(context.Background(), "echo", nil); err == nil {
			t.Errorf("%s: expected an error", name)
		}
		if n := e.count("tools/call"); n != 1 {
			t.Errorf("%s: tools/call sent %d times, want exactly 1", name, n)
		}
	}
	// a connection that dies mid-response is not replayed either
	var calls int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "server/discover":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}}`, req.ID)
		case "tools/call":
			mu.Lock()
			calls++
			mu.Unlock()
			hj, _ := w.(http.Hijacker)
			conn, _, _ := hj.Hijack()
			conn.Close()
		}
	}))
	defer srv.Close()
	c, err := NewWithProfile(context.Background(), "s", srv.URL, nil, false, 5, ProfileModern)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(context.Background(), "echo", nil); err == nil {
		t.Fatal("expected an error")
	}
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("tools/call replayed after a dropped connection: %d", calls)
	}
}

func TestModernResultType(t *testing.T) {
	for name, tc := range map[string]struct{ body, want string }{
		"input_required": {`{"jsonrpc":"2.0","id":2,"result":{"resultType":"input_required","inputRequests":{"a":{"method":"elicitation/create"}}}}`, "asked for further input"},
		"unknown":        {`{"jsonrpc":"2.0","id":2,"result":{"resultType":"stream"}}`, `resultType "stream"`},
	} {
		e := newEraServer(t, "modern")
		c, err := connectEra(t, e, ProfileModern, nil)
		if err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		e.override = func(m string, _ http.Header) (int, string, bool) { return 200, tc.body, m == "tools/call" }
		e.mu.Unlock()
		if _, err := c.Call(context.Background(), "echo", nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
		if n := e.count("tools/call"); n != 1 {
			t.Errorf("%s: tools/call sent %d times", name, n)
		}
	}
}

func TestModernRespectsTTL(t *testing.T) {
	// no ttl: the tool metadata is used for the life of the client, no re-list
	e := newEraServer(t, "modern")
	c, _ := connectEra(t, e, ProfileModern, nil)
	ctx := context.Background()
	if _, err := c.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	if _, err := c.Call(ctx, "echo", nil); err != nil {
		t.Fatal(err)
	}
	if n := e.count("tools/list"); n != 1 {
		t.Fatalf("tools/list sent %d times without a ttl", n)
	}
	// ttlMs 50: stale metadata is refreshed before the next call, fresh metadata is not
	e = newEraServer(t, "modern")
	e.listTTL = `,"ttlMs":50,"cacheScope":"private"`
	c, _ = connectEra(t, e, ProfileModern, nil)
	if _, err := c.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Call(ctx, "echo", nil); err != nil || e.count("tools/list") != 1 {
		t.Fatalf("fresh metadata re-listed: %d (%v)", e.count("tools/list"), err)
	}
	time.Sleep(120 * time.Millisecond)
	if _, err := c.Call(ctx, "echo", nil); err != nil || e.count("tools/list") != 2 {
		t.Fatalf("stale metadata not refreshed: %d lists (%v)", e.count("tools/list"), err)
	}
	if c.listScope != "private" {
		t.Fatalf("cacheScope = %q", c.listScope)
	}
}

func TestLegacySessionCleanupUsesNegotiatedVersionOnly(t *testing.T) {
	// legacy lifecycle (initialize, DELETE with the session) is unchanged for a legacy server
	e := newEraServer(t, "legacy404")
	c, err := connectEra(t, e, ProfileAuto, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	del := e.last("DELETE")
	if del == nil || del.header.Get("Mcp-Session-Id") != "legacy-sess" || del.header.Get("MCP-Protocol-Version") != "2025-06-18" {
		t.Fatalf("DELETE = %+v", del)
	}
}

// 2026-07-28 servers MUST NOT send requests on a response stream; one that does wants an answer
// this client cannot give, so the call fails at once instead of waiting.
func TestModernServerRequestOnStreamIsSurfaced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method == "server/discover" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}}`, req.ID)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"jsonrpc\":\"2.0\",\"id\":77,\"method\":\"sampling/createMessage\",\"params\":{}}\n\n")
		fmt.Fprintf(w, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[]}}\n\n", req.ID)
	}))
	defer srv.Close()
	c, err := NewWithProfile(context.Background(), "s", srv.URL, nil, false, 5, ProfileModern)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Tools(context.Background()); err == nil || !strings.Contains(err.Error(), "sampling/createMessage") {
		t.Fatalf("err = %v", err)
	}
}

// In 2026-07-28 an empty-string nextCursor is a valid cursor (only an absent/null one ends the
// list); in earlier revisions an empty cursor meant the end.
func TestModernEmptyStringCursorContinues(t *testing.T) {
	var mu sync.Mutex
	var cursors []string
	serve := func(modern bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ID     int    `json:"id"`
				Method string `json:"method"`
				Params struct {
					Cursor *string `json:"cursor"`
				} `json:"params"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			switch req.Method {
			case "server/discover":
				if !modern {
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32601,"message":"nope"}}`, req.ID)
					return
				}
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"supportedVersions":["2026-07-28"],"capabilities":{"tools":{}}}}`, req.ID)
			case "initialize":
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
			case "tools/list":
				mu.Lock()
				if req.Params.Cursor == nil {
					cursors = append(cursors, "<none>")
				} else {
					cursors = append(cursors, "'"+*req.Params.Cursor+"'")
				}
				mu.Unlock()
				if req.Params.Cursor == nil {
					fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"a"}],"nextCursor":""}}`, req.ID)
					return
				}
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"b"}]}}`, req.ID)
			default:
				w.WriteHeader(http.StatusAccepted)
			}
		}))
	}
	for _, tc := range []struct {
		modern bool
		want   int
		cur    string
	}{{true, 2, "<none>,''"}, {false, 1, "<none>"}} {
		mu.Lock()
		cursors = nil
		mu.Unlock()
		srv := serve(tc.modern)
		c, err := New(context.Background(), "s", srv.URL, nil, false, 5)
		if err != nil {
			t.Fatal(err)
		}
		tools, err := c.Tools(context.Background())
		_ = c.Close()
		srv.Close()
		mu.Lock()
		got := strings.Join(cursors, ",")
		mu.Unlock()
		if err != nil || len(tools) != tc.want || got != tc.cur {
			t.Errorf("modern=%v: %d tools, cursors %s, err %v; want %d tools, cursors %s", tc.modern, len(tools), got, err, tc.want, tc.cur)
		}
	}
}
