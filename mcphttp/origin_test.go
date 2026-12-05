package mcphttp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// sink is a destination that must never be reached; it records every request.
func sink(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		t.Errorf("request reached forbidden destination: %s %s auth=%q key=%q", r.Method, r.URL, r.Header.Get("Authorization"), r.Header.Get("X-Api-Key"))
		w.WriteHeader(http.StatusAccepted)
	}))
	t.Cleanup(s.Close)
	return s, &hits
}

var credHeaders = map[string]string{"Authorization": "Bearer synthetic-token", "X-Api-Key": "synthetic-key"}

func TestCheckSameOrigin(t *testing.T) {
	cases := []struct {
		base, target string
		ok           bool
	}{
		{"https://mcp.example/sse", "https://mcp.example/message?s=1", true},
		{"https://MCP.example/sse", "https://mcp.example:443/message", true},
		{"http://mcp.example/sse", "http://mcp.example:80/m", true},
		{"https://mcp.example/sse", "https://evil.example/m", false},
		{"https://mcp.example/sse", "https://mcp.example:8443/m", false},
		{"https://mcp.example/sse", "http://mcp.example/m", false},     // downgrade
		{"https://mcp.example/sse", "http://mcp.example:443/m", false}, // downgrade, same port
		{"http://mcp.example/sse", "https://mcp.example/m", false},     // unapproved origin change
		{"https://mcp.example/sse", "https://mcp.example.evil/m", false},
		{"https://mcp.example/sse", "ftp://mcp.example/m", false},
	}
	for _, c := range cases {
		err := checkSameOrigin(c.base, c.target)
		if (err == nil) != c.ok {
			t.Errorf("%s -> %s: err=%v want ok=%v", c.base, c.target, err, c.ok)
		}
	}
}

func TestStreamableRedirectToOtherOriginNeverReceivesCredentials(t *testing.T) {
	other, hits := sink(t)
	for _, code := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusFound} {
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL+"/mcp", code)
		}))
		_, err := New(context.Background(), "s", origin.URL, credHeaders, false, 5)
		origin.Close()
		if err == nil {
			t.Fatalf("redirect %d to another origin was followed", code)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("destination reached %d times", hits.Load())
	}
}

func TestStreamableSameOriginRedirectFollowed(t *testing.T) {
	var gotKey atomic.Value
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/old" {
			http.Redirect(w, r, srv.URL+"/mcp", http.StatusTemporaryRedirect)
			return
		}
		gotKey.Store(r.Header.Get("X-Api-Key"))
		var req struct {
			ID     int    `json:"id"`
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.Method == "server/discover" { // a legacy server: the modern probe is answered with a non-modern error
			fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"error":{"code":-32601,"message":"Method not found"}}`, req.ID)
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%d,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`, req.ID)
	}))
	defer srv.Close()
	// the default (auto) path: the discover probe and the initialize both travel the redirect
	if _, err := New(context.Background(), "s", srv.URL+"/old", credHeaders, false, 5); err != nil {
		t.Fatal(err)
	}
	if gotKey.Load() != "synthetic-key" {
		t.Fatalf("same-origin redirect lost header: %v", gotKey.Load())
	}
}

func TestSSEEndpointOnOtherOriginRejected(t *testing.T) {
	other, hits := sink(t)
	otherHost := strings.TrimPrefix(other.URL, "http://")
	cases := map[string]struct {
		endpoint func(host string) string
		tls      bool
	}{
		"absolute other host": {func(string) string { return other.URL + "/message" }, false},
		"scheme-relative":     {func(string) string { return "//" + otherHost + "/message" }, false},
		"https to http":       {func(h string) string { return "http://" + h + "/message" }, true},
	}
	for name, c := range cases {
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: endpoint\ndata: %s\n\n", c.endpoint(r.Host))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		})
		var srv *httptest.Server
		if c.tls {
			srv = httptest.NewTLSServer(h)
		} else {
			srv = httptest.NewServer(h)
		}
		_, err := NewSSE(context.Background(), "s", srv.URL+"/sse", credHeaders, c.tls)
		srv.Close()
		if err == nil {
			t.Errorf("%s: cross-origin endpoint accepted", name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("destination reached %d times", hits.Load())
	}
}

func TestSSEStreamRedirectToOtherOriginRejected(t *testing.T) {
	other, hits := sink(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/sse", http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	if _, err := NewSSE(context.Background(), "s", origin.URL+"/sse", credHeaders, false); err == nil {
		t.Fatal("cross-origin SSE redirect followed")
	}
	if hits.Load() != 0 {
		t.Fatal("destination reached")
	}
}

func TestSSEMessagePostRedirectRejected(t *testing.T) {
	other, hits := sink(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message\n\n")
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		http.Redirect(w, r, other.URL+"/message", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	if _, err := NewSSE(context.Background(), "s", srv.URL+"/sse", credHeaders, false); err == nil {
		t.Fatal("redirected message POST followed")
	}
	if hits.Load() != 0 {
		t.Fatal("destination reached")
	}
}

func TestSSERelativeEndpointAccepted(t *testing.T) {
	var gotKey atomic.Value
	msgs := make(chan struct{}, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "event: endpoint\ndata: /message?sessionId=a\n\n")
			w.(http.Flusher).Flush()
			for {
				select {
				case <-msgs:
					fmt.Fprint(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{\"tools\":{}}}}\n\n")
					w.(http.Flusher).Flush()
				case <-r.Context().Done():
					return
				}
			}
		}
		gotKey.Store(r.Header.Get("X-Api-Key"))
		w.WriteHeader(http.StatusAccepted)
		msgs <- struct{}{}
	}))
	defer srv.Close()
	c, err := NewSSE(context.Background(), "s", srv.URL+"/sse", credHeaders, false)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if gotKey.Load() != "synthetic-key" {
		t.Fatalf("header not sent to same-origin endpoint: %v", gotKey.Load())
	}
}

func TestNewRejectsNonHTTPURL(t *testing.T) {
	if _, err := New(context.Background(), "s", "file:///etc/passwd", nil, false, 1); err == nil {
		t.Fatal("non-http URL accepted")
	}
}
