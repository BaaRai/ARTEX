package sandbox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"
)

// O6 capture chain: with a capture upstream set, every lane tunnels through
// the parent proxy (the panel MITM lane), so worker traffic keeps landing in
// the global traffic store; a dead parent falls back to the direct dial —
// capture is best-effort, the policy decision already happened.
func TestEgressProxyCaptureUpstreamChainsAndFallsBack(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "hello-capture")
	}))
	defer target.Close()
	_, tPort, err := net.SplitHostPort(target.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	parentCalls := 0
	parent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "only CONNECT here", http.StatusMethodNotAllowed)
			return
		}
		parentCalls++
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("parent hijack unsupported")
			return
		}
		clientConn, _, herr := hj.Hijack()
		if herr != nil {
			return
		}
		defer clientConn.Close()
		// Dial the LOOPBACK port of the target, not its name: the test process
		// cannot resolve target.test, and a 502 here used to let the fallback
		// path pass while the tunnel itself stayed unexercised (audit I4).
		_, tPortFromHost, derr := net.SplitHostPort(r.Host)
		if derr != nil {
			tPortFromHost = tPort
		}
		up, uerr := net.Dial("tcp", "127.0.0.1:"+tPortFromHost)
		if uerr != nil {
			_, _ = io.WriteString(clientConn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer up.Close()
		_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(up, clientConn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(clientConn, up); done <- struct{}{} }()
		<-done
	}))
	defer parent.Close()

	logger := NewEgressLogger("task-cap", filepath.Join(t.TempDir(), "egress.jsonl"), io.Discard)
	defer logger.Close() // the fd would otherwise pin TempDir on Windows (audit I2)
	pol, err := NewEgressPolicy("task-cap", []string{"target.test"}, []string{"127.0.0.1/32"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host == "target.test" {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return nil, errors.New("nxdomain")
	}

	ep := NewEgressProxy(pol)
	ep.SetCaptureUpstream(parent.Listener.Addr().String())
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer httpLn.Close()
	go func() { _ = ep.httpServer.Serve(httpLn) }()

	proxyURL, _ := url.Parse("http://" + httpLn.Addr().String())
	cl := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}

	// Chained lane: the request must transite the parent tunnel.
	resp, err := cl.Get("http://target.test:" + tPort + "/x")
	if err != nil {
		t.Fatalf("chained HTTP via sidecar+parent failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello-capture" || parentCalls != 1 {
		t.Fatalf("chained lane: body=%q parentCalls=%d (want hello-capture/1)", body, parentCalls)
	}

	// Dead parent: fallback keeps the lane alive without new parent calls.
	ep.SetCaptureUpstream("127.0.0.1:1")
	resp2, err := cl.Get("http://target.test:" + tPort + "/y")
	if err != nil {
		t.Fatalf("fallback lane failed: %v", err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if string(body2) != "hello-capture" || parentCalls != 1 {
		t.Fatalf("fallback lane: body=%q parentCalls=%d (want hello-capture/1)", body2, parentCalls)
	}
}
