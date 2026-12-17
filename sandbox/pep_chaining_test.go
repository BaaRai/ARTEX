package sandbox

// PR3 loopback tests for upstream proxy chaining: a mock upstream stands in
// for the per-task PEP's Plane 1, and every test asserts the invariant that
// makes PEP mode safe — the policy decides first, and ONLY allowed traffic
// ever reaches the upstream (no direct-internet bypass), with the pre-PR3
// logging and 403/502 semantics preserved.

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// mockPEPUpstream is a loopback stand-in for the PEP's HTTP proxy plane. It
// denies configured hosts with 403 (the PEP's scope gate), relays CONNECT
// tunnels to a raw backend, and answers allowed plain requests with a marker
// header so tests can prove the response really came from the upstream.
type mockPEPUpstream struct {
	mu      sync.Mutex
	seen    []string
	denied  map[string]bool
	backend string // raw TCP target CONNECT tunnels are relayed to
}

func (m *mockPEPUpstream) record(what string) {
	m.mu.Lock()
	m.seen = append(m.seen, what)
	m.mu.Unlock()
}

func (m *mockPEPUpstream) wants(rawHost string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	host := strings.TrimSuffix(rawHost, ".")
	// CONNECT targets arrive as host:port; plain absolute URLs as host.
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return m.denied[host]
}

func (m *mockPEPUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		m.record("CONNECT " + r.Host)
		if m.wants(r.Host) {
			http.Error(w, "pep deny", http.StatusForbidden)
			return
		}
		up, err := net.Dial("tcp", m.backend)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer up.Close()
		c, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		relayBidirectional(c, buf, up)
		return
	}
	m.record("GET " + r.URL.Host + r.URL.RequestURI())
	if m.wants(r.URL.Host) {
		http.Error(w, "pep deny", http.StatusForbidden)
		return
	}
	w.Header().Set("X-Mock-PEP", "allow")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "pep-allowed-body")
}

// rawHTTPBackend is a TCP listener answering every connection with one fixed
// HTTP response, the way a CONNECT tunnel target does from the mock PEP's
// point of view.
func rawHTTPBackend(t *testing.T, status, header, body string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, status+"\r\n"+header+"\r\nContent-Length: "+strconv.Itoa(len(body))+"\r\nConnection: close\r\n\r\n"+body)
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

// serveEgressProxy runs an EgressProxy on a loopback listener for the test.
func serveEgressProxy(t *testing.T, p *EgressProxy) (addr string, client *http.Client) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	pu, err := url.Parse("http://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return ln.Addr().String(), &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu)},
		Timeout:   10 * time.Second,
	}
}

// pepChainingPolicy returns a policy that allows the test domains and pins
// them to loopback (the upstream branch never dials that address; the Check
// just has to pass, exactly as on a real scope).
func pepChainingPolicy(t *testing.T, domains ...string) (*EgressPolicy, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	pol, err := NewEgressPolicy("task-pep", domains, []string{"127.0.0.1/32"}, NewEgressLogger("task-pep", logFile, io.Discard))
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return pol, logFile
}

func egressDecisions(t *testing.T, logFile string) []EgressLogEntry {
	t.Helper()
	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatal(err)
	}
	var out []EgressLogEntry
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if line == "" {
			continue
		}
		var e EgressLogEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("audit log line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func TestUpstreamChainingPlainHTTP(t *testing.T) {
	pol, logFile := pepChainingPolicy(t, "allowed.test", "pepdenied.test")
	mock := &mockPEPUpstream{denied: map[string]bool{"pepdenied.test": true}, backend: "127.0.0.1:1"}
	mockSrv := httptest.NewServer(mock)
	t.Cleanup(mockSrv.Close)
	uc, err := NewUpstreamChain("http://"+mockSrv.Listener.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(pol)
	p.Upstream = uc
	addr, client := serveEgressProxy(t, p)
	_ = addr

	// Allow: the response comes from the upstream with its marker header.
	resp, err := client.Get("http://allowed.test/hello")
	if err != nil {
		t.Fatalf("allowed request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed request status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Mock-PEP") != "allow" || string(body) != "pep-allowed-body" {
		t.Fatalf("allowed response not relayed from the upstream: status=%d header=%q body=%q", resp.StatusCode, resp.Header.Get("X-Mock-PEP"), body)
	}

	// Upstream deny: the PEP's 403 reaches the client through the chain.
	resp, err = client.Get("http://pepdenied.test/hello")
	if err != nil {
		t.Fatalf("upstream-denied request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("upstream-denied request status = %d, want 403", resp.StatusCode)
	}

	// Policy refusal: 403 BEFORE the upstream sees anything (zero bypass).
	resp, err = client.Get("http://outofscope.test/hello")
	if err != nil {
		t.Fatalf("out-of-scope request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope request status = %d, want 403", resp.StatusCode)
	}
	for _, seen := range mock.seen {
		if strings.Contains(seen, "outofscope.test") {
			t.Fatalf("out-of-scope host reached the upstream: %q", seen)
		}
	}

	// Audit entries keep the pre-PR3 semantics.
	decisions := egressDecisions(t, logFile)
	var allowedEntry, deniedEntry bool
	for _, e := range decisions {
		if e.Host == "allowed.test" && e.Decision == "allow" {
			allowedEntry = true
		}
		if e.Host == "outofscope.test" && e.Decision == "deny" {
			deniedEntry = true
		}
	}
	if !allowedEntry || !deniedEntry {
		t.Fatalf("audit entries missing: allow=%t deny=%t (%+v)", allowedEntry, deniedEntry, decisions)
	}
}

func TestUpstreamChainingCONNECT(t *testing.T) {
	pol, _ := pepChainingPolicy(t, "allowed.test", "pepdenied.test")
	backend := rawHTTPBackend(t, "HTTP/1.1 200 OK", "X-Mock-PEP: tunnel", "tunnel-body")
	mock := &mockPEPUpstream{denied: map[string]bool{"pepdenied.test": true}, backend: backend}
	mockSrv := httptest.NewServer(mock)
	t.Cleanup(mockSrv.Close)
	uc, err := NewUpstreamChain("http://"+mockSrv.Listener.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}
	p := NewEgressProxy(pol)
	p.Upstream = uc
	proxyAddr, _ := serveEgressProxy(t, p)

	// Allow: the tunnel is established and carries the backend's response.
	conn, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT through upstream: status=%v err=%v", resp, err)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	answer, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if !strings.Contains(string(answer), "X-Mock-PEP: tunnel") || !strings.Contains(string(answer), "tunnel-body") {
		t.Fatalf("tunnel did not carry the backend response: %q", answer)
	}

	// Upstream deny: the PEP refuses the tunnel, the proxy answers 502
	// (an upstream failure, not a scope refusal).
	conn2, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_ = conn2.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn2, "CONNECT pepdenied.test:443 HTTP/1.1\r\nHost: pepdenied.test:443\r\n\r\n")
	resp2, err := http.ReadResponse(bufio.NewReader(conn2), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream-denied CONNECT status = %d, want 502", resp2.StatusCode)
	}

	// Policy refusal stays a 403 and never reaches the upstream.
	conn3, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn3.Close()
	_ = conn3.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn3, "CONNECT outofscope.test:443 HTTP/1.1\r\nHost: outofscope.test:443\r\n\r\n")
	resp3, err := http.ReadResponse(bufio.NewReader(conn3), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("out-of-scope CONNECT status = %d, want 403", resp3.StatusCode)
	}
	for _, seen := range mock.seen {
		if strings.Contains(seen, "outofscope.test") {
			t.Fatalf("out-of-scope CONNECT reached the upstream: %q", seen)
		}
	}
}

// TestCaptureChainThroughUpstream runs the whole PR3 path in miniature:
// worker-style client -> leg 1 (capture) -> fake recorder -> direct leg ->
// upstream (the PEP) -> target. Both plain HTTP and CONNECT must come out the
// other end through the PEP, headers intact.
func TestCaptureChainThroughUpstream(t *testing.T) {
	pol, _ := pepChainingPolicy(t, "allowed.test")
	backend := rawHTTPBackend(t, "HTTP/1.1 200 OK", "X-Mock-PEP: tunnel", "tunnel-body")
	mock := &mockPEPUpstream{backend: backend}
	mockSrv := httptest.NewServer(mock)
	t.Cleanup(mockSrv.Close)
	uc, err := NewUpstreamChain("http://"+mockSrv.Listener.Addr().String(), "")
	if err != nil {
		t.Fatal(err)
	}

	serve := func(h http.Handler) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })
		return ln.Addr().String()
	}

	// The direct leg is where the capture chain dials out; in PEP mode it
	// chains into the upstream — exactly what cmd/artex-egress-proxy wires.
	direct := NewEgressProxy(pol)
	direct.LogPrefix = "capture-"
	direct.Upstream = uc
	directAddr := serve(direct)

	rec := &fakeRecorder{t: t, direct: directAddr}
	recAddr := serve(rec)

	_, directPortStr, _ := net.SplitHostPort(directAddr)
	directPort, _ := strconv.Atoi(directPortStr)
	leg1 := NewEgressProxy(pol)
	leg1.Capture = &CaptureChain{Upstream: recAddr, DirectPort: directPort, Token: testCaptureToken}
	leg1Addr := serve(leg1)

	pu, _ := url.Parse("http://" + leg1Addr)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 10 * time.Second}

	// Plain HTTP through the full chain.
	resp, err := client.Get("http://allowed.test/hello")
	if err != nil {
		t.Fatalf("chained plain request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Mock-PEP") != "allow" || string(body) != "pep-allowed-body" {
		t.Fatalf("chained plain request did not exit through the PEP: status=%d header=%q body=%q", resp.StatusCode, resp.Header.Get("X-Mock-PEP"), body)
	}

	// CONNECT through the full chain. One bufio.Reader for the response and
	// the tunnel: a second reader would miss bytes already buffered.
	conn, err := net.Dial("tcp", leg1Addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT allowed.test:443 HTTP/1.1\r\nHost: allowed.test:443\r\n\r\n")
	br := bufio.NewReader(conn)
	resp2, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("chained CONNECT: status=%v err=%v", resp2, err)
	}
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: allowed.test\r\n\r\n")
	answer, _ := io.ReadAll(br)
	if !strings.Contains(string(answer), "X-Mock-PEP: tunnel") {
		t.Fatalf("chained tunnel did not exit through the PEP: %q", answer)
	}

	// Both legs logged, and the PEP saw exactly one CONNECT + one GET.
	foundConnect, foundPlain := false, false
	for _, seen := range mock.seen {
		if strings.HasPrefix(seen, "CONNECT allowed.test") {
			foundConnect = true
		}
		if strings.HasPrefix(seen, "GET allowed.test") {
			foundPlain = true
		}
	}
	if !foundConnect || !foundPlain {
		t.Fatalf("upstream did not see the chained traffic: %v", mock.seen)
	}
}

// TestNewUpstreamChainFailClosed: an unusable upstream configuration is an
// error, never a silent fallback to direct egress.
func TestNewUpstreamChainFailClosed(t *testing.T) {
	if _, err := NewUpstreamChain("", ""); err == nil {
		t.Fatal("empty upstream URL must be an error")
	}
	if _, err := NewUpstreamChain("http://", ""); err == nil {
		t.Fatal("hostless upstream URL must be an error")
	}
	if _, err := NewUpstreamChain("ftp://127.0.0.1:8080", ""); err == nil {
		t.Fatal("non-http upstream scheme must be an error")
	}
	if _, err := NewUpstreamChain("http://127.0.0.1:8080", filepath.Join(t.TempDir(), "missing.pem")); err == nil {
		t.Fatal("a missing CA file must be an error (fail closed)")
	}
	bad := filepath.Join(t.TempDir(), "notcert.pem")
	if err := os.WriteFile(bad, []byte("definitely not a PEM certificate"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := NewUpstreamChain("http://127.0.0.1:8080", bad); err == nil {
		t.Fatal("a CA file with no certificates must be an error")
	}
	// A valid config, CA unset: transport has no custom roots.
	uc, err := NewUpstreamChain("http://127.0.0.1:8080", "")
	if err != nil {
		t.Fatal(err)
	}
	if uc.transport().TLSClientConfig != nil {
		t.Fatal("transport must not set a CA pool when no CA file is configured")
	}
}
