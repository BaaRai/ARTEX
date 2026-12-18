package server

import (
	"testing"
)

// With no per-tool proxy configured, a custom HTTP tool defaults to the
// Global Proxy path instead of direct egress (both non-sandbox and sandbox use
// the same choice).
func TestChooseHTTPToolProxyDefaultsToGlobalProxy(t *testing.T) {
	s := &Server{m: &Manager{globalProxy: "http://127.0.0.1:8888"}}
	p := s.chooseHTTPToolProxy(httpExec{URL: "http://api.example.com/"})
	if p.url != "http://127.0.0.1:8888" || p.own != "" {
		t.Fatalf("default proxy = %+v, want the global proxy", p)
	}
	// An explicit per-tool proxy still wins.
	p = s.chooseHTTPToolProxy(httpExec{URL: "http://api.example.com/", Proxy: "http://10.0.0.5:8080"})
	if p.url != "http://10.0.0.5:8080" || p.own != "http://10.0.0.5:8080" {
		t.Fatalf("own proxy = %+v, want the per-tool proxy", p)
	}
	// No proxy configured stays direct.
	empty := &Server{m: &Manager{}}
	if p := empty.chooseHTTPToolProxy(httpExec{URL: "http://api.example.com/"}); p.url != "" {
		t.Fatalf("empty manager proxy = %+v, want direct", p)
	}
}
