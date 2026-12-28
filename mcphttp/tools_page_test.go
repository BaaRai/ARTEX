package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// listTools runs Tools against a server that answers tools/list with page(cursor)
// and returns the tool names, joined.
func listTools(t *testing.T, page func(cursor string) string) (string, error) {
	t.Helper()
	srv := newLocalMCPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Cursor string `json:"cursor"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.ID == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result := `{"protocolVersion":"2025-11-25"}`
		if req.Method == "tools/list" {
			result = page(req.Params.Cursor)
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, result)
	}))
	c, err := New(context.Background(), "s", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	tools, err := c.Tools(context.Background())
	var names []string
	for _, tool := range tools {
		names = append(names, strings.TrimPrefix(tool.Name(), "mcp__s__"))
	}
	return strings.Join(names, " "), err
}

func TestToolsReadsEveryPage(t *testing.T) {
	pages := map[string]string{
		"":   `{"tools":[{"name":"a"},{"name":"b"}],"nextCursor":"p2"}`,
		"p2": `{"tools":[],"nextCursor":"p3"}`, // an empty page is not the end
		"p3": `{"tools":[{"name":"c"}]}`,
	}
	got, err := listTools(t, func(cursor string) string { return pages[cursor] })
	if err != nil || got != "a b c" {
		t.Fatalf("tools %q, err %v; want a b c", got, err)
	}
}

// The server is untrusted: it must not keep the client asking for pages.
func TestToolsStopsOnEndlessPages(t *testing.T) {
	got, err := listTools(t, func(string) string { return `{"tools":[{"name":"a"}],"nextCursor":"again"}` })
	if err != nil || got != "a" {
		t.Errorf("server that ignores the cursor: tools %q, err %v; want a", got, err)
	}
	n := 0
	if _, err = listTools(t, func(string) string {
		n++
		return fmt.Sprintf(`{"tools":[{"name":"t%d"}],"nextCursor":"c%d"}`, n, n)
	}); err == nil || n != mcpMaxToolPages {
		t.Errorf("endless new cursors: err %v after %d pages, want an error after %d", err, n, mcpMaxToolPages)
	}
	n = 0
	big := strings.Repeat("x", mcpMaxRPCBytes/2)
	if _, err = listTools(t, func(string) string {
		n++
		return fmt.Sprintf(`{"tools":[{"name":"t%d","description":%q}],"nextCursor":"c%d"}`, n, big, n)
	}); err == nil || n != 2 {
		t.Errorf("large pages: err %v after %d pages, want an error after 2", err, n)
	}
}
