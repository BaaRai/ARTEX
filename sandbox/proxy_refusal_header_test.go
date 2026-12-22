package sandbox

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A refusal by the egress proxy must be identifiable from the response alone:
// a bare CONNECT 403 is otherwise indistinguishable from a target WAF or a
// dead platform.
func TestEgressProxyRefusalCarriesHeader(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	srv := httptest.NewServer(NewEgressProxy(pol))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")

	dial := func() net.Conn {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	t.Run("CONNECT", func(t *testing.T) {
		conn := dial()
		fmt.Fprintf(conn, "CONNECT evil.example:443 HTTP/1.1\r\nHost: evil.example:443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if got := resp.Header.Get(EgressRefusalHeader); got != "deny" {
			t.Fatalf("%s = %q, want deny", EgressRefusalHeader, got)
		}
	})

	t.Run("plain HTTP", func(t *testing.T) {
		conn := dial()
		fmt.Fprintf(conn, "GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if got := resp.Header.Get(EgressRefusalHeader); got != "deny" {
			t.Fatalf("%s = %q, want deny", EgressRefusalHeader, got)
		}
	})
}

// A target on direct traffic cannot spoof the refusal marker.
func TestDirectTargetCannotSpoofRefusalHeader(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(EgressRefusalHeader, "deny")
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	srv := httptest.NewServer(NewEgressProxy(pol))
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	resp, err := client.Get("http://allowed.example" + strings.TrimPrefix(target.URL, "http://127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get(EgressRefusalHeader); got != "" {
		t.Fatalf("%s = %q from a target, want it stripped", EgressRefusalHeader, got)
	}
}

// A refusal classification relayed from an upstream leg through capture is
// not trusted: the capture chain crosses a CONNECT tunnel, where the direct
// leg cannot strip target-supplied headers, so a marker there may come from
// the target itself. Only markers this proxy writes are forwarded.
func TestCaptureStripsUpstreamRefusalHeader(t *testing.T) {
	pol, _ := captureTestPolicy(t)
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(EgressRefusalHeader, "deny")
		http.Error(w, "egress denied", http.StatusForbidden)
	}))
	defer direct.Close()
	p := NewEgressProxy(pol)
	p.Capture = &CaptureChain{Upstream: strings.TrimPrefix(direct.URL, "http://"), DirectPort: 3128, Token: "tok"}
	srv := httptest.NewServer(p)
	defer srv.Close()
	pu, _ := url.Parse(srv.URL)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	resp, err := client.Get("http://allowed.example/x")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || resp.Header.Get(EgressRefusalHeader) != "" {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("captured refusal = %d %q (%s), want 403 without the marker", resp.StatusCode, resp.Header.Get(EgressRefusalHeader), body)
	}
}
