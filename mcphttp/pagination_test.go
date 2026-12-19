package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
)

// A server may return tools in pages; every page must be listed, and a cursor
// that does not advance must stop the client instead of looping.
func TestToolsFollowsPagination(t *testing.T) {
	pages := map[string]string{
		"":   `{"tools":[{"name":"alpha","inputSchema":{"type":"object"}}],"nextCursor":"p2"}`,
		"p2": `{"tools":[{"name":"beta","inputSchema":{"type":"object"}}],"nextCursor":"p3"}`,
		"p3": `{"tools":[{"name":"gamma","inputSchema":{"type":"object"}}]}`,
	}
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			rpcRequest
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{},"serverInfo":{"name":"t","version":"0"}}}`, req.ID)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			page, ok := pages[req.Params.Cursor]
			if !ok {
				page = `{"tools":[]}`
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, page)
		default:
			http.NotFound(w, r)
		}
	}))

	cl, err := New(context.Background(), "srv", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	tools, err := cl.Tools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, tool := range tools {
		got[tool.Name()] = true
	}
	for _, want := range []string{"mcp__srv__alpha", "mcp__srv__beta", "mcp__srv__gamma"} {
		if !got[want] {
			t.Fatalf("tools = %v, missing %s", got, want)
		}
	}
	if len(tools) != 3 {
		t.Fatalf("listed %d tools, want 3", len(tools))
	}
}
