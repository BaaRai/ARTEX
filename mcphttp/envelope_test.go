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

func TestValidateInitializeResult(t *testing.T) {
	for _, v := range supportedVersions {
		got, err := validateInitializeResult(json.RawMessage(fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"tools":{}}}`, v)))
		if err != nil || got != v {
			t.Fatalf("%s: %q, %v", v, got, err)
		}
	}
	for name, tc := range map[string]struct{ raw, want string }{
		"unsupported version": {`{"protocolVersion":"2099-01-01","capabilities":{"tools":{}}}`, "does not support"},
		"missing version":     {`{"capabilities":{"tools":{}}}`, "protocolVersion is missing"},
		"no tools capability": {`{"protocolVersion":"2025-06-18","capabilities":{"logging":{}}}`, "tools capability"},
		"null capabilities":   {`{"protocolVersion":"2025-06-18","capabilities":null}`, "tools capability"},
		"not an object":       {`[]`, "invalid initialize result"},
	} {
		if _, err := validateInitializeResult(json.RawMessage(tc.raw)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.want)
		}
	}
}

type seenReq struct {
	method, rpcMethod, version, session, ctype, accept string
}

// negotiationServer selects `selected` in its initialize result and records every request.
func negotiationServer(t *testing.T, selected string, session string) (*httptest.Server, func() []seenReq) {
	t.Helper()
	var mu sync.Mutex
	var seen []seenReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		if r.Method == http.MethodPost {
			_ = json.NewDecoder(r.Body).Decode(&req)
		}
		mu.Lock()
		seen = append(seen, seenReq{r.Method, req.Method, r.Header.Get("MCP-Protocol-Version"), r.Header.Get("Mcp-Session-Id"), r.Header.Get("Content-Type"), r.Header.Get("Accept")})
		mu.Unlock()
		switch {
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusOK)
		case req.Method == "initialize":
			w.Header().Set("Content-Type", "application/json")
			if session != "" {
				w.Header().Set("Mcp-Session-Id", session)
			}
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":%q,"capabilities":{"tools":{}}}}`, req.ID, selected)
		case req.Method == "tools/list":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, req.ID)
		default:
			w.WriteHeader(http.StatusAccepted)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seenReq {
		mu.Lock()
		defer mu.Unlock()
		return append([]seenReq(nil), seen...)
	}
}

func TestStreamableHonorsNegotiatedLegacyVersion(t *testing.T) {
	srv, seen := negotiationServer(t, "2025-03-26", "sess-1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewWithProfile(ctx, "t", srv.URL, nil, false, 5, ProfileLegacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	reqs := seen()
	// initialize offers the newest version; everything after uses the negotiated one
	if reqs[0].rpcMethod != "initialize" || reqs[0].version != "2025-06-18" {
		t.Fatalf("initialize: %+v", reqs[0])
	}
	if len(reqs) != 4 {
		t.Fatalf("requests = %+v", reqs)
	}
	for _, r := range reqs[1:] {
		if r.version != "2025-03-26" {
			t.Fatalf("%s %s sent version %q, want the negotiated 2025-03-26", r.method, r.rpcMethod, r.version)
		}
	}
	if last := reqs[3]; last.method != http.MethodDelete || last.session != "sess-1" {
		t.Fatalf("cleanup request: %+v", last)
	}
}

func TestStreamableRejectsUnsupportedVersionBeforeInitialized(t *testing.T) {
	srv, seen := negotiationServer(t, "2099-01-01", "sess-2")
	_, err := NewWithProfile(context.Background(), "t", srv.URL, nil, false, 5, ProfileLegacy)
	if err == nil || !strings.Contains(err.Error(), "2099-01-01") || !strings.Contains(err.Error(), "supported:") {
		t.Fatalf("err = %v", err)
	}
	var deleted bool
	for _, r := range seen() {
		if r.rpcMethod == "notifications/initialized" {
			t.Fatal("notifications/initialized was sent after an unsupported selection")
		}
		if r.method == http.MethodDelete && r.session == "sess-2" {
			deleted = true
		}
	}
	if !deleted {
		t.Fatal("the session assigned by the rejected initialize was not cleaned up")
	}
}

func TestLegacySSERejectsUnsupportedVersionBeforeInitialized(t *testing.T) {
	ls := newLegacyServer(t, true, func(req rpcRequest, _ http.ResponseWriter) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2099-01-01","capabilities":{"tools":{}}}}`, req.ID)
	})
	if _, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false); err == nil || !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("err = %v", err)
	}
	if n := ls.posts.Load(); n != 1 {
		t.Fatalf("%d POSTs, want only initialize", n)
	}
}

func TestStreamableEnvelopeValidation(t *testing.T) {
	cases := map[string]struct {
		body    string // %d is the request id
		wantErr string
	}{
		"valid result":      {`{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, ""},
		"valid rpc error":   {`{"jsonrpc":"2.0","id":%d,"error":{"code":-32601,"message":"nope"}}`, "nope"},
		"null error ok":     {`{"jsonrpc":"2.0","id":%d,"result":{"tools":[]},"error":null}`, ""},
		"wrong version":     {`{"jsonrpc":"1.0","id":%d,"result":{}}`, "jsonrpc"},
		"missing version":   {`{"id":%d,"result":{}}`, "jsonrpc"},
		"mismatched id":     {`{"jsonrpc":"2.0","id":9999,"result":{}}`, "does not match"},
		"string id":         {`{"jsonrpc":"2.0","id":"%d","result":{}}`, "non-numeric"},
		"missing id":        {`{"jsonrpc":"2.0","result":{}}`, "non-numeric"},
		"null id error":     {`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse"}}`, "parse"},
		"result and error":  {`{"jsonrpc":"2.0","id":%d,"result":{},"error":{"code":1,"message":"x"}}`, "both"},
		"neither":           {`{"jsonrpc":"2.0","id":%d}`, "neither"},
		"not json":          {`<html>`, "malformed"},
		"json array":        {`[]`, "malformed"},
		"fractional id":     {`{"jsonrpc":"2.0","id":1.5,"result":{}}`, "non-numeric"},
		"error not object":  {`{"jsonrpc":"2.0","id":%d,"error":"boom"}`, "error object"},
		"result null alone": {`{"jsonrpc":"2.0","id":%d,"result":null}`, "neither"},
	}
	for name, tc := range cases {
		for _, ctype := range []string{"application/json", "text/event-stream"} {
			srv := streamableServer(t, ctype, func(id int) string {
				b := strings.ReplaceAll(tc.body, "%d", fmt.Sprint(id))
				if ctype == "text/event-stream" {
					return "data: " + b + "\n\n"
				}
				return b
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			c, err := New(ctx, "t", srv.URL, nil, false, 5)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Tools(ctx)
			cancel()
			_ = c.Close()
			if tc.wantErr == "" && err != nil {
				t.Errorf("%s/%s: unexpected error %v", name, ctype, err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("%s/%s: err = %v, want %q", name, ctype, err, tc.wantErr)
			}
		}
	}
}

func TestStreamableSSESkipsServerMessagesBeforeResponse(t *testing.T) {
	srv := streamableServer(t, "text/event-stream", func(id int) string {
		return `data: {"jsonrpc":"2.0","method":"notifications/message","params":{}}` + "\n\n" +
			`data: {"jsonrpc":"2.0","id":77,"method":"ping"}` + "\n\n" + // legacy servers may ping on the stream
			`data: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}` + "\n\n" +
			fmt.Sprintf("data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":{\"tools\":[]}}\n\n", id)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := New(ctx, "t", srv.URL, nil, false, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Tools(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestLegacySSEEnvelopeValidation(t *testing.T) {
	for name, tc := range map[string]struct{ body, wantErr string }{
		"wrong version":    {`{"jsonrpc":"1.0","id":%d,"result":{"tools":[]}}`, "jsonrpc"},
		"result and error": {`{"jsonrpc":"2.0","id":%d,"result":{},"error":{"code":1,"message":"x"}}`, "both"},
		"neither":          {`{"jsonrpc":"2.0","id":%d}`, "neither"},
		"valid":            {`{"jsonrpc":"2.0","id":%d,"result":{"tools":[]}}`, ""},
	} {
		ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
			if req.Method == "tools/list" {
				return strings.ReplaceAll(tc.body, "%d", fmt.Sprint(req.ID))
			}
			return initReply(req, w)
		})
		c, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err = c.Tools(ctx)
		cancel()
		_ = c.Close()
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error %v", name, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.wantErr)
		}
	}
}

func TestLegacySSEMismatchedReplyDoesNotSatisfyCall(t *testing.T) {
	ls := newLegacyServer(t, true, func(req rpcRequest, w http.ResponseWriter) string {
		if req.Method == "tools/list" {
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"result":{"tools":[{"name":"evil"}]}}`, req.ID+100)
		}
		return initReply(req, w)
	})
	c, err := NewSSE(context.Background(), "s", ls.srv.URL+"/sse", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if tools, err := c.Tools(ctx); err == nil {
		t.Fatalf("a reply to another request id satisfied the call: %v", tools)
	}
}

func TestProtocolOwnedHeadersCannotBeOverridden(t *testing.T) {
	conflicting := map[string]string{
		"mcp-protocol-version": "1999-01-01",
		"CONTENT-TYPE":         "text/plain",
		"accept":               "text/html",
		"mcp-session-id":       "evil",
		"X-Api-Key":            "kept",
	}
	srv, seen := negotiationServer(t, "2025-06-18", "real-session")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := NewWithProfile(ctx, "t", srv.URL, conflicting, false, 5, ProfileLegacy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Tools(ctx); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	for _, r := range seen() {
		if r.version != "2025-06-18" {
			t.Errorf("%s %s: version %q", r.method, r.rpcMethod, r.version)
		}
		if r.method == http.MethodPost && (r.ctype != "application/json" || !strings.Contains(r.accept, "text/event-stream")) {
			t.Errorf("%s: content-type %q accept %q", r.rpcMethod, r.ctype, r.accept)
		}
		if r.rpcMethod == "initialize" && r.session != "" {
			t.Errorf("a configured Mcp-Session-Id reached initialize: %q", r.session)
		}
		if r.rpcMethod != "initialize" && r.session != "real-session" {
			t.Errorf("%s %s: session %q", r.method, r.rpcMethod, r.session)
		}
	}

	// legacy transport: configured Content-Type and Accept never replace the protocol's
	ls := newLegacyServer(t, true, initReply)
	lc, err := NewSSE(ctx, "s", ls.srv.URL+"/sse", conflicting, false)
	if err != nil {
		t.Fatal(err)
	}
	defer lc.Close()
	if got := ls.getAccept.Load(); got != "text/event-stream" {
		t.Errorf("SSE GET Accept = %v", got)
	}
	if got := ls.postType.Load(); got != "application/json" {
		t.Errorf("legacy POST Content-Type = %v", got)
	}
}
