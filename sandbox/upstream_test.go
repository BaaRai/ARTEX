package sandbox

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

// With a Global Proxy upstream configured, the task egress proxy must not dial
// targets directly: it tunnels the hostname through the upstream proxy after
// the task policy approves the resolved address.
func TestEgressPolicyDialsThroughUpstreamGlobalProxy(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	seen := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		seen <- req.Method + " " + req.Host
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nok")
	}()

	policy, err := NewEgressPolicy("t1", []string{"target.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.7")}, nil
	}
	u, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	policy.Upstream = u

	conn, addr, err := policy.DialPinned(context.Background(), "target.example", 443, "https-connect")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if addr.String() != "203.0.113.7" {
		t.Fatalf("resolved address = %s, want 203.0.113.7", addr)
	}
	select {
	case got := <-seen:
		if got != "CONNECT target.example:443" {
			t.Fatalf("upstream saw %q, want CONNECT target.example:443", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("upstream proxy was not contacted")
	}
}

func TestValidateExecRequestGlobalProxy(t *testing.T) {
	req := ExecRequest{Argv: []string{"true"}, GlobalProxy: "  socks5h://u:p@proxy.example:1080  "}
	if err := ValidateExecRequest(&req); err != nil {
		t.Fatalf("valid global proxy rejected: %v", err)
	}
	if req.GlobalProxy != "socks5h://u:p@proxy.example:1080" {
		t.Fatalf("GlobalProxy = %q, want trimmed value", req.GlobalProxy)
	}
	bad := ExecRequest{Argv: []string{"true"}, GlobalProxy: "ftp://user:secret@bad.example:21"}
	err := ValidateExecRequest(&bad)
	if err == nil || !strings.Contains(err.Error(), "global_proxy") {
		t.Fatalf("invalid global proxy: err = %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks proxy credentials: %v", err)
	}
}
