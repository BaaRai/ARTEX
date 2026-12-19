package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// A tool name containing "__" makes mcp__server__tool ambiguous, and a
// duplicate would silently shadow an earlier tool; both must fail discovery
// instead of producing a broken agent tool set.
func TestToolsRejectsAmbiguousNames(t *testing.T) {
	toolsJSON := `[
		{"name":"ok_tool","description":"fine","inputSchema":{"type":"object"}},
		{"name":"bad__tool","description":"ambiguous","inputSchema":{"type":"object"}}
	]`
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":%s}}`, req.ID, toolsJSON)
		default:
			http.NotFound(w, r)
		}
	}))

	cl, err := New(context.Background(), "srv", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if _, err := cl.Tools(context.Background()); err == nil || !strings.Contains(err.Error(), "invalid or duplicate tool name") {
		t.Fatalf("Tools() = %v, want an invalid-name error", err)
	}
}
