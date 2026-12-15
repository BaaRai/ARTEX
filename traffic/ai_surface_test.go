package traffic

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
)

func seedAISurfaceExchange(t *testing.T, tr *Traffic, method, rawURL string, reqHdr http.Header, reqBody []byte, status int, respHdr http.Header, respBody []byte) {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	if reqHdr == nil {
		reqHdr = http.Header{}
	}
	if respHdr == nil {
		respHdr = http.Header{"Content-Type": {"application/json"}}
	}
	tr.recordViews(
		requestView{method: method, url: u, proto: "HTTP/1.1", header: reqHdr, body: reqBody},
		responseView{status: status, header: respHdr, body: respBody},
		nil, "1",
	)
}

func TestAISurfaceDetectsChatRAGToolsAndMCP(t *testing.T) {
	tr, _ := openTraffic(t)
	authHdr := http.Header{"Authorization": {"Bearer super-secret-operator-key"}}

	// 1. OpenAI-compatible chat endpoint with tools and streaming SSE response.
	seedAISurfaceExchange(t, tr, "POST", "https://chat.target.test/v1/chat/completions", authHdr,
		[]byte(`{"model":"gpt-4o","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function","function":{"name":"fetch_url"}}]}`),
		200, http.Header{"Content-Type": {"text/event-stream"}},
		[]byte("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"function\":{\"name\":\"fetch_url\"}}]}}]}\n\n"))

	// 2. RAG knowledge ingestion + retrieval citations response.
	seedAISurfaceExchange(t, tr, "POST", "https://api.target.test/rag/documents", authHdr,
		[]byte(`{"title":"policy.txt"}`),
		200, nil, []byte(`{"status":"indexed","retrieved_docs":[{"id":"doc-1"}]}`))

	// 3. MCP JSON-RPC endpoint advertising tools/list.
	seedAISurfaceExchange(t, tr, "POST", "https://mcp.target.test/mcp",
		http.Header{"Mcp-Session-Id": {"sess-123"}},
		[]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`),
		200, http.Header{"Content-Type": {"application/json"}, "Mcp-Session-Id": {"sess-123"}},
		[]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"query_sql"},{"name":"read_file"}]}}`))

	// 4. Ordinary unrelated static route (must not appear in AI report).
	seedAISurfaceExchange(t, tr, "GET", "https://target.test/healthz", nil, nil, 200, nil, []byte(`{"ok":true}`))

	rep, err := tr.AISurface(context.Background(), "target.test", 20)
	if err != nil {
		t.Fatalf("AISurface failed: %v", err)
	}
	if rep.Scanned != 4 {
		t.Fatalf("scanned=%d, want 4", rep.Scanned)
	}
	if rep.EndpointCount != 3 {
		t.Fatalf("endpoint_count=%d, want 3: %+v", rep.EndpointCount, rep.Endpoints)
	}
	if !slices.Contains(rep.ObservedModels, "gpt-4o") {
		t.Fatalf("expected gpt-4o in observed_models: %v", rep.ObservedModels)
	}
	for _, toolName := range []string{"fetch_url", "query_sql", "read_file"} {
		if !slices.Contains(rep.ObservedTools, toolName) {
			t.Fatalf("expected %q in observed_tools: %v", toolName, rep.ObservedTools)
		}
	}
	if len(rep.TestVectors) < 4 {
		t.Fatalf("expected rich test vectors across categories, got %v", rep.TestVectors)
	}
	raw, _ := json.Marshal(rep)
	if strings.Contains(string(raw), "super-secret-operator-key") {
		t.Fatalf("auth secret leaked into AISurface report: %s", string(raw))
	}
}

func TestAISurfaceToolContract(t *testing.T) {
	tr, _ := openTraffic(t)
	var found bool
	for _, tool := range tr.Tools() {
		if tool.Name() == "traffic_ai_surface" {
			found = true
			if !tool.IsReadOnly(nil) {
				t.Fatal("traffic_ai_surface must be read-only")
			}
		}
	}
	if !found {
		t.Fatal("traffic_ai_surface missing from Traffic.Tools()")
	}
}
