package sandbox

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
