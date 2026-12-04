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

// pagedListResult builds the tools/list result for the cursor in params, given pages keyed by
// cursor ("" is the first page). A page value is the raw JSON of the result.
func pagedListResult(pages map[string]string, params json.RawMessage) (string, string) {
	var p struct {
		Cursor string `json:"cursor"`
	}
	_ = json.Unmarshal(params, &p)
	res, ok := pages[p.Cursor]
	if !ok {
		return "", p.Cursor
	}
	return res, p.Cursor
}

func page(next string, names ...string) string {
	var tools []string
	for _, n := range names {
		tools = append(tools, fmt.Sprintf(`{"name":%q,"description":"d","inputSchema":{"type":"object"}}`, n))
	}
	out := `{"tools":[` + strings.Join(tools, ",") + `]`
	if next != "" {
		out += fmt.Sprintf(`,"nextCursor":%q`, next)
	}
	return out + `}`
}

type pagedStreamable struct {
	srv     *httptest.Server
	mu      sync.Mutex
	cursors []string
}

func newPagedStreamable(t *testing.T, pages map[string]string, delay time.Duration) *pagedStreamable {
	t.Helper()
	ps := &pagedStreamable{}
	ps.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int             `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
		case "tools/list":
			res, cur := pagedListResult(pages, req.Params)
			ps.mu.Lock()
			ps.cursors = append(ps.cursors, cur)
			ps.mu.Unlock()
			if delay > 0 && cur != "" {
				time.Sleep(delay)
			}
			if res == "" {
				fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32602,"message":"bad cursor"}}`, req.ID)
				return
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, res)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(ps.srv.Close)
	return ps
}

func toolNames(t *testing.T, c *Client) ([]string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ts, err := c.Tools(ctx)
	var names []string
	for _, x := range ts {
		names = append(names, x.Name())
	}
	return names, err
}

func connectPaged(t *testing.T, ps *pagedStreamable, timeoutSeconds int) *Client {
	t.Helper()
	c, err := New(context.Background(), "s", ps.srv.URL, nil, false, timeoutSeconds)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestToolsFollowsEveryPage(t *testing.T) {
	ps := newPagedStreamable(t, map[string]string{
		"":   page("c2", "alpha", "beta"),
		"c2": page("c3", "gamma"),
		"c3": page("", "delta"),
	}, 0)
	names, err := toolNames(t, connectPaged(t, ps, 5))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mcp__s__alpha", "mcp__s__beta", "mcp__s__gamma", "mcp__s__delta"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v", names, want)
	}
	if got := strings.Join(ps.cursors, "|"); got != "|c2|c3" {
		t.Fatalf("cursors sent = %q, want the first page without a cursor then each opaque nextCursor", got)
	}
}

func TestToolsPagingLegacySSE(t *testing.T) {
	pages := map[string]string{"": page("p2", "one"), "p2": page("", "two")}
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method != "tools/list" {
			return initReply(req, w)
		}
		raw, _ := json.Marshal(req.Params)
		res, _ := pagedListResult(pages, raw)
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":%s}`, req.ID, res)
	})
	c, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	names, err := toolNames(t, c)
	if err != nil || len(names) != 2 {
		t.Fatalf("names = %v, err = %v", names, err)
	}
}

func TestToolsPagingFailures(t *testing.T) {
	old := [3]int{maxToolPages, maxToolEntries, maxCursorBytes}
	t.Cleanup(func() { maxToolPages, maxToolEntries, maxCursorBytes = old[0], old[1], old[2] })
	maxToolPages, maxToolEntries, maxCursorBytes = 3, 4, 16

	cases := map[string]struct {
		pages   map[string]string
		wantErr string
	}{
		"cursor cycle": {map[string]string{"": page("a", "t1"), "a": page("b", "t2"), "b": page("a", "t3")}, "repeated a cursor"},
		"same cursor":  {map[string]string{"": page("a", "t1"), "a": page("a", "t2")}, "repeated a cursor"},
		"too many pages": {map[string]string{"": page("a", "t1"), "a": page("b", "t2"), "b": page("c", "t3"),
			"c": page("", "t4")}, "more than 3 pages"},
		"too many entries":       {map[string]string{"": page("a", "t1", "t2", "t3"), "a": page("", "t4", "t5")}, "more than 4 tools"},
		"duplicate across pages": {map[string]string{"": page("a", "t1"), "a": page("", "t1")}, "duplicate tool name"},
		"unnamed tool":           {map[string]string{"": page("a", "t1"), "a": `{"tools":[{"description":"x"}]}`}, "without a name"},
		"non-string cursor":      {map[string]string{"": `{"tools":[],"nextCursor":5}`}, "not a string"},
		"oversized cursor":       {map[string]string{"": page(strings.Repeat("x", 17), "t1")}, "nextCursor exceeds"},
		"second page rpc error":  {map[string]string{"": page("gone", "t1")}, "page 2"},
	}
	for name, tc := range cases {
		ps := newPagedStreamable(t, tc.pages, 0)
		names, err := toolNames(t, connectPaged(t, ps, 5))
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.wantErr)
		}
		if len(names) != 0 {
			t.Errorf("%s: a partial catalog was returned: %v", name, names)
		}
	}
	// ordinary boundaries stay accepted: exactly maxToolPages pages and exactly maxToolEntries tools
	ps := newPagedStreamable(t, map[string]string{"": page("a", "t1", "t2"), "a": page("b", "t3"), "b": page("", "t4")}, 0)
	if names, err := toolNames(t, connectPaged(t, ps, 5)); err != nil || len(names) != 4 {
		t.Fatalf("at the limits: %v, %v", names, err)
	}
}

func TestToolsTotalTimeBounded(t *testing.T) {
	// every later page takes 700ms; with a 1s total budget the 3-page walk cannot finish,
	// even though each single request is well inside its own limit
	ps := newPagedStreamable(t, map[string]string{"": page("a", "t1"), "a": page("b", "t2"), "b": page("", "t3")}, 700*time.Millisecond)
	c := connectPaged(t, ps, 1)
	start := time.Now()
	names, err := toolNames(t, c)
	if err == nil || len(names) != 0 {
		t.Fatalf("names = %v, err = %v", names, err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("discovery not bounded: %v", d)
	}
}
