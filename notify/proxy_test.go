package notify

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// This file covers the global-egress-proxy wiring for notification deliveries:
// with a proxy set, every IM-channel and SMTP delivery is tunnelled through it
// (the platform sees the proxy exit, not this host); with none, deliveries go
// direct exactly as before. The proxy path is what makes notify anonymous by
// default when ARTEX_PROXY_ADDR is configured.

// startConnectProxy runs a minimal HTTP CONNECT proxy on 127.0.0.1 and returns
// its URL plus a counter of the CONNECTs it handled. After replying 200 it pipes
// bytes both ways between client and target, which is all
// fingerprint.dialHTTPProxy needs to tunnel an HTTP request.
func startConnectProxy(t *testing.T) (proxyURL string, connects *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	connects = &atomic.Int64{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				br := bufio.NewReader(c)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				// Drain the request headers up to the blank line.
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" || line == "\n" {
						break
					}
				}
				parts := strings.Fields(reqLine)
				if len(parts) < 2 || !strings.EqualFold(parts[0], "CONNECT") {
					_, _ = c.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
					return
				}
				up, err := net.Dial("tcp", parts[1])
				if err != nil {
					_, _ = c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer func() { _ = up.Close() }()
				if _, err := c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
					return
				}
				connects.Add(1)
				go func() { _, _ = io.Copy(up, br) }()
				_, _ = io.Copy(c, up)
			}()
		}
	}()
	return "http://" + ln.Addr().String(), connects
}

func dingTalkTarget(t *testing.T, hit *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit.Add(1)
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestDeliveryRoutesThroughGlobalProxy proves a delivery is tunnelled through the
// configured proxy: the target receives exactly one request, and the proxy
// handled exactly one CONNECT for it — so the connection was not made direct.
func TestDeliveryRoutesThroughGlobalProxy(t *testing.T) {
	var hit atomic.Int64
	target := dingTalkTarget(t, &hit)
	proxyURL, connects := startConnectProxy(t)

	SetProxyResolver(func() string { return proxyURL })
	t.Cleanup(func() { SetProxyResolver(nil) })
	t.Setenv(AllowLocalTargetsEnv, "1") // target is loopback; let the literal through

	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": target.URL + "/robot/send"},
		Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("delivery through proxy failed: %v", err)
	}
	if got := hit.Load(); got != 1 {
		t.Fatalf("target should have received exactly one delivery, got %d", got)
	}
	if got := connects.Load(); got != 1 {
		t.Fatalf("proxy should have handled exactly one CONNECT, got %d — delivery did not go through the proxy", got)
	}
}

// TestDeliveryGoesDirectWithoutProxy is the counterpart: with no resolver the
// delivery connects directly and the proxy sees nothing.
func TestDeliveryGoesDirectWithoutProxy(t *testing.T) {
	var hit atomic.Int64
	target := dingTalkTarget(t, &hit)
	_, connects := startConnectProxy(t)

	SetProxyResolver(nil) // no proxy → direct
	t.Cleanup(func() { SetProxyResolver(nil) })
	t.Setenv(AllowLocalTargetsEnv, "1")

	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": target.URL + "/robot/send"},
		Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("direct delivery failed: %v", err)
	}
	if got := hit.Load(); got != 1 {
		t.Fatalf("target should have received the delivery, got %d", got)
	}
	if got := connects.Load(); got != 0 {
		t.Fatalf("proxy should see nothing on the direct path, got %d CONNECTs", got)
	}
}

// TestProxyDeliveryBlocksLoopbackByDefault checks the SSRF guard still applies on
// the proxy path: with the escape hatch off, a loopback target literal is refused
// before it reaches the proxy.
func TestProxyDeliveryBlocksLoopbackByDefault(t *testing.T) {
	var hit atomic.Int64
	target := dingTalkTarget(t, &hit)
	proxyURL, connects := startConnectProxy(t)

	SetProxyResolver(func() string { return proxyURL })
	t.Cleanup(func() { SetProxyResolver(nil) })
	t.Setenv(AllowLocalTargetsEnv, "") // default: deny loopback

	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": target.URL + "/robot/send"},
		Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("delivery to a loopback target should be refused by default even through a proxy")
	}
	if got := hit.Load(); got != 0 {
		t.Fatalf("target should not have been reached, got %d hits", got)
	}
	if got := connects.Load(); got != 0 {
		t.Fatalf("proxy should not have been used for a refused target, got %d CONNECTs", got)
	}
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("refusal should explain the opt-in: %v", err)
	}
}
