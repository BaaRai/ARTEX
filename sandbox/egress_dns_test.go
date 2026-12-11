package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestEgressProxyReportsDNSFailureApartFromScopeRefusal: an in-scope name with
// no address is a 502 and a resolve_failed audit record, not a 403 deny, so an agent
// does not read "no public record" as "waiting for approval"; an out-of-scope
// name stays a 403 deny, and an unreachable upstream is a 502 error.
func TestEgressProxyReportsDNSFailureApartFromScopeRefusal(t *testing.T) {
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("task-41", logFile, io.Discard)
	pol, err := NewEgressPolicy("task-41", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "gone.target.test":
			return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
		case "empty.target.test":
			return nil, nil
		case "closed.target.test":
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	// A closed local port for the upstream failure case.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := l.Addr().(*net.TCPAddr).Port
	l.Close()

	ep := NewEgressProxy(pol)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() { _ = ep.ServeSOCKS5(ctx, socksLn) }()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 10 * time.Second}
	status := func(u string) (int, string) {
		t.Helper()
		resp, err := cl.Get(u)
		if err != nil {
			t.Fatalf("GET %s: %v", u, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := status("http://gone.target.test/"); code != http.StatusBadGateway || !strings.Contains(body, "TARGET_RESOLVE_FAILED") {
		t.Fatalf("unresolvable in-scope host = %d %q, want 502 naming the DNS failure", code, body)
	}
	if code, _ := status("http://empty.target.test/"); code != http.StatusBadGateway {
		t.Fatalf("in-scope host without addresses = %d, want 502", code)
	}
	if code, _ := status("http://outside.example/"); code != http.StatusForbidden {
		t.Fatalf("out-of-scope host = %d, want 403", code)
	}
	if code, _ := status("http://closed.target.test:" + itoa(closedPort) + "/"); code != http.StatusBadGateway {
		t.Fatalf("unreachable upstream = %d, want 502", code)
	}

	// SOCKS5 CONNECT to the unresolvable name: reply 0x04 host unreachable.
	sc, err := net.DialTimeout("tcp", socksLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	greet := make([]byte, 2)
	if _, err := io.ReadFull(sc, greet); err != nil {
		t.Fatal(err)
	}
	name := "gone.target.test"
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len(name))}, name...)
	req = append(req, 0, 80)
	_, _ = sc.Write(req)
	rep := make([]byte, 10)
	if _, err := io.ReadFull(sc, rep); err != nil || rep[1] != 0x04 {
		t.Fatalf("socks5 unresolvable reply = %x err=%v, want 0x04", rep, err)
	}

	logger.Close()
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range bytes.Split(raw, []byte{'\n'}) {
		var e EgressLogEntry
		if json.Unmarshal(line, &e) == nil && e.Host != "" {
			got[e.Host] = e.Decision
		}
	}
	want := map[string]string{
		"gone.target.test":   EgressDecisionResolveFailed,
		"empty.target.test":  EgressDecisionResolveFailed,
		"outside.example":    "deny",
		"closed.target.test": EgressDecisionError,
	}
	for h, d := range want {
		if got[h] != d {
			t.Errorf("audit decision for %s = %q, want %q (log: %v)", h, got[h], d, got)
		}
	}
}

func TestEgressErrorClassification(t *testing.T) {
	if s := egressErrorStatus(errors.New("egress denied: x")); s != http.StatusForbidden {
		t.Fatalf("policy refusal = %d", s)
	}
	if c := socksReplyCode(errors.New("egress denied: x")); c != 0x02 {
		t.Fatalf("policy refusal socks = %x", c)
	}
	dns := errors.Join(errors.New("ctx"), ErrEgressDNS)
	if egressErrorStatus(dns) != http.StatusBadGateway || socksReplyCode(dns) != 0x04 {
		t.Fatal("dns failure must be 502 / 0x04")
	}
	up := errors.Join(errors.New("ctx"), ErrEgressUpstream)
	if egressErrorStatus(up) != http.StatusBadGateway || socksReplyCode(up) != 0x05 {
		t.Fatal("upstream failure must be 502 / 0x05")
	}
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
