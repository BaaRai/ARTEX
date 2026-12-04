package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	actool "github.com/mkilijanek/Norma/tool"
)

// resultServer serves one tool "t" with an optional outputSchema; tools/call answers with the
// configured result JSON and records the raw arguments it received.
type resultServer struct {
	srv    *httptest.Server
	result atomic.Value // string
	mu     sync.Mutex
	args   []string
	calls  atomic.Int32
}

func newResultServer(t *testing.T, outputSchema string, result string) *resultServer {
	t.Helper()
	rs := &resultServer{}
	rs.result.Store(result)
	schema := ""
	if outputSchema != "" {
		schema = `,"outputSchema":` + outputSchema
	}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Arguments json.RawMessage `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"t","inputSchema":{"type":"object"}%s}]}}`, req.ID, schema)
		case "tools/call":
			rs.calls.Add(1)
			rs.mu.Lock()
			rs.args = append(rs.args, string(req.Params.Arguments))
			rs.mu.Unlock()
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, rs.result.Load().(string))
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

func (rs *resultServer) client(t *testing.T) (*Client, actool.CoreTool) {
	t.Helper()
	c, err := New(context.Background(), "s", rs.srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, err := c.Tools(ctx)
	if err != nil || len(tools) != 1 {
		t.Fatalf("Tools() = %v, %v", tools, err)
	}
	return c, tools[0]
}

func runTool(t *testing.T, tl actool.CoreTool, in string) (string, bool) {
	t.Helper()
	res, err := tl.Call(context.Background(), json.RawMessage(in), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	var sb strings.Builder
	for _, b := range res.Content {
		sb.WriteString(b.Text)
	}
	return sb.String(), res.IsError
}

func TestAgentResultRepresentations(t *testing.T) {
	const objSchema = `{"type":"object","required":["n"],"properties":{"n":{"type":"integer"}}}`
	cases := map[string]struct {
		schema, result string
		want           []string // substrings, in order
		notWant        []string
		isErr          bool
	}{
		"text only keeps block boundaries": {"",
			`{"content":[{"type":"text","text":"one"},{"type":"text","text":"two"}]}`,
			[]string{"one\ntwo"}, nil, false},
		"structured only is not an empty success": {objSchema,
			`{"content":[],"structuredContent":{"n":5}}`,
			[]string{`structuredContent: {"n":5}`}, nil, false},
		"mixed text and structured": {objSchema,
			`{"content":[{"type":"text","text":"summary"}],"structuredContent":{"n":5}}`,
			[]string{"summary\nstructuredContent: {\"n\":5}"}, nil, false},
		"text that already carries the structured value is not duplicated": {objSchema,
			`{"content":[{"type":"text","text":"{ \"n\": 5 }"}],"structuredContent":{"n":5}}`,
			[]string{`{ "n": 5 }`}, []string{"structuredContent:"}, false},
		"isError is preserved": {"",
			`{"content":[{"type":"text","text":"boom"}],"isError":true}`,
			[]string{"boom"}, nil, true},
		"isError result is not schema validated": {objSchema,
			`{"content":[{"type":"text","text":"boom"}],"isError":true,"structuredContent":{"n":"x"}}`,
			[]string{"boom"}, nil, true},
		"schema mismatch is an error": {objSchema,
			`{"content":[],"structuredContent":{"n":"five"}}`,
			[]string{"does not match the tool's outputSchema"}, nil, true},
		"missing required property": {objSchema,
			`{"content":[],"structuredContent":{}}`,
			[]string{"outputSchema"}, nil, true},
		"external $ref is refused": {`{"type":"object","properties":{"a":{"$ref":"http://evil.example/s.json"}}}`,
			`{"content":[],"structuredContent":{"a":1}}`,
			[]string{"does not resolve"}, nil, true},
		"image and audio become markers": {"",
			`{"content":[{"type":"text","text":"x"},{"type":"image","data":"QUJD","mimeType":"image/png"},{"type":"audio","data":"QQ==","mimeType":"audio/wav"}]}`,
			[]string{"x\n[MCP image content not shown: mimeType=image/png, 4 base64 bytes]\n[MCP audio content not shown"}, nil, false},
		"resource link is a marker and not fetched": {"",
			`{"content":[{"type":"resource_link","uri":"http://127.0.0.1:1/secret","name":"n"}]}`,
			[]string{"resource link (not fetched): uri=http://127.0.0.1:1/secret, name=n"}, nil, false},
		"embedded text resource": {"",
			`{"content":[{"type":"resource","resource":{"uri":"file:///a","mimeType":"text/plain","text":"body"}}]}`,
			[]string{"embedded resource: uri=file:///a", "body"}, nil, false},
		"embedded binary resource": {"",
			`{"content":[{"type":"resource","resource":{"uri":"file:///b","blob":"QUJD"}}]}`,
			[]string{"binary content not shown: 4 base64 bytes"}, nil, false},
		"unknown block type is explicit": {"",
			`{"content":[{"type":"hologram","x":1}]}`,
			[]string{`unsupported type "hologram"`}, nil, false},
		"block without type":   {"", `{"content":[{"text":"x"}]}`, []string{"has no type"}, nil, false},
		"content not an array": {"", `{"content":"x"}`, []string{"content must be an array"}, nil, true},
	}
	for name, tc := range cases {
		rs := newResultServer(t, tc.schema, tc.result)
		_, tl := rs.client(t)
		out, isErr := runTool(t, tl, `{}`)
		pos := 0
		for _, w := range tc.want {
			i := strings.Index(out[pos:], w)
			if i < 0 {
				t.Errorf("%s: %q missing (in order) from %q", name, w, out)
				break
			}
			pos += i + len(w)
		}
		for _, w := range tc.notWant {
			if strings.Contains(out, w) {
				t.Errorf("%s: unexpected %q in %q", name, w, out)
			}
		}
		if isErr != tc.isErr {
			t.Errorf("%s: isError = %v, want %v (%q)", name, isErr, tc.isErr, out)
		}
	}
}

func TestResourceLinkIsNeverFetched(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer target.Close()
	rs := newResultServer(t, "", fmt.Sprintf(`{"content":[{"type":"resource_link","uri":%q}]}`, target.URL+"/x"))
	c, tl := rs.client(t)
	runTool(t, tl, `{}`)
	if _, err := c.Call(context.Background(), "t", nil); err == nil {
		t.Fatal("Call of a link-only result must be an explicit error")
	}
	if _, err := c.CallResult(context.Background(), "t", nil); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the resource_link uri was fetched %d times", hits.Load())
	}
}

func TestStructuredContentOverValidationLimit(t *testing.T) {
	big := `{"content":[],"structuredContent":{"s":"` + strings.Repeat("a", maxStructuredBytes) + `"}}`
	rs := newResultServer(t, `{"type":"object"}`, big)
	_, tl := rs.client(t)
	out, isErr := runTool(t, tl, `{}`)
	if !isErr || !strings.Contains(out, "validation limit") {
		t.Fatalf("out = %.120q isErr = %v", out, isErr)
	}
}

func TestMalformedInputRejectedBeforeCall(t *testing.T) {
	rs := newResultServer(t, "", `{"content":[{"type":"text","text":"ok"}]}`)
	_, tl := rs.client(t)
	for name, in := range map[string]string{
		"invalid json": `{"a":`,
		"array":        `[1,2]`,
		"string":       `"x"`,
		"number":       `5`,
	} {
		out, isErr := runTool(t, tl, in)
		if !isErr || !strings.Contains(out, "arguments") {
			t.Errorf("%s: out = %q isErr = %v", name, out, isErr)
		}
	}
	if n := rs.calls.Load(); n != 0 {
		t.Fatalf("remote tool called %d times for malformed input", n)
	}
	// valid input goes through, big integers exactly
	if out, isErr := runTool(t, tl, `{"id": 12345678901234567890}`); isErr || out != "ok" {
		t.Fatalf("out = %q isErr = %v", out, isErr)
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if len(rs.args) != 1 || rs.args[0] != `{"id":12345678901234567890}` {
		t.Fatalf("remote saw %v", rs.args)
	}
}

func TestOutboundArguments(t *testing.T) {
	for _, in := range []string{"", "  ", "null"} {
		if got, err := outboundArguments([]byte(in)); err != nil || string(got) != "{}" {
			t.Errorf("%q: %s, %v", in, got, err)
		}
	}
	if _, err := outboundArguments([]byte(`{"a":` + strings.Repeat("1", maxArgumentBytes) + `}`)); err == nil {
		t.Error("oversized arguments accepted")
	}
}

// Existing text callers (the ScopeSentry sync reads one JSON text block through Call) are unchanged.
func TestCallKeepsTextBehaviour(t *testing.T) {
	rs := newResultServer(t, "", `{"content":[{"type":"text","text":"{\"a\":"},{"type":"text","text":"1}"}]}`)
	c, _ := rs.client(t)
	got, err := c.Call(context.Background(), "t", map[string]any{"k": "v"})
	if err != nil || got != `{"a":1}` {
		t.Fatalf("Call() = %q, %v", got, err)
	}
	rs.result.Store(`{"content":[{"type":"text","text":"bad"}],"isError":true}`)
	got, err = c.Call(context.Background(), "t", nil)
	if err == nil || got != "bad" || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("isError Call() = %q, %v", got, err)
	}
	// structured-only: the JSON is the text, not an empty success
	rs.result.Store(`{"content":[],"structuredContent":{"rows":[1,2]}}`)
	if got, err = c.Call(context.Background(), "t", nil); err != nil || got != `{"rows":[1,2]}` {
		t.Fatalf("structured-only Call() = %q, %v", got, err)
	}
	// mixed: text callers keep the text blocks only
	rs.result.Store(`{"content":[{"type":"text","text":"hi"},{"type":"image","data":"QQ==","mimeType":"image/png"}],"structuredContent":{"x":1}}`)
	if got, err = c.Call(context.Background(), "t", nil); err != nil || got != "hi" {
		t.Fatalf("mixed Call() = %q, %v", got, err)
	}
	// CallResult exposes everything
	res, err := c.CallResult(context.Background(), "t", nil)
	if err != nil || res.Text != "hi" || string(res.Structured) != `{"x":1}` || res.Unsupported != 1 || len(res.Segments) != 2 {
		t.Fatalf("CallResult() = %+v, %v", res, err)
	}
	// Call with non-object arguments is refused locally
	before := rs.calls.Load()
	if _, err := c.Call(context.Background(), "t", []int{1}); err == nil || rs.calls.Load() != before {
		t.Fatalf("array arguments reached the server: %v", err)
	}
}

func TestCallValidatesAgainstDiscoveredOutputSchema(t *testing.T) {
	rs := newResultServer(t, `{"type":"object","required":["n"],"properties":{"n":{"type":"integer"}}}`, `{"content":[],"structuredContent":{"n":"x"}}`)
	c, _ := rs.client(t) // Tools() has run, so the schema is known
	if _, err := c.Call(context.Background(), "t", nil); err == nil || !strings.Contains(err.Error(), "outputSchema") {
		t.Fatalf("err = %v", err)
	}
	rs.result.Store(`{"content":[],"structuredContent":{"n":3}}`)
	if got, err := c.Call(context.Background(), "t", nil); err != nil || got != `{"n":3}` {
		t.Fatalf("Call() = %q, %v", got, err)
	}
}
