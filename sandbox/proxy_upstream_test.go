package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// The recording proxy returns a marked request to the task proxy's direct leg.
// That leg must honor the panel's configured global proxy after its own scope
// check and pin, rather than always dialling the target from the task network.
func TestCaptureReturnLegUsesGlobalProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "genuine content for %s", r.Host)
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	_, targetPort, err := net.SplitHostPort(targetAddr)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var connects []string
	var authorization []string
	gateway := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		mu.Lock()
		connects = append(connects, r.Host)
		authorization = append(authorization, r.Header.Get("Proxy-Authorization"))
		mu.Unlock()
		up, err := net.Dial("tcp", r.Host)
		if err != nil {
			http.Error(w, "target unavailable", http.StatusBadGateway)
			return
		}
		defer up.Close()
		client, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, client) }()
		_, _ = io.Copy(client, up)
	}))
	defer gateway.Close()
	gatewayURL, _ := url.Parse(gateway.URL + "/")
	gatewayURL.User = url.UserPassword("operator", "secret")

	pol, err := NewEgressPolicy("capture-route", []string{"target.test"}, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = fixedResolver(map[string]string{"target.test": "127.0.0.1"})
	if err := SetCaptureUpstreamProxy(pol, gatewayURL.String()); err != nil {
		t.Fatal(err)
	}
	client, recorder, _ := captureChain(t, pol)
	resp, err := client.Get("http://target.test:" + targetPort + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "genuine content for target.test:"+targetPort {
		t.Fatalf("response = %d %q", resp.StatusCode, body)
	}
	mu.Lock()
	gotConnects := append([]string(nil), connects...)
	gotAuthorization := append([]string(nil), authorization...)
	mu.Unlock()
	if len(gotConnects) != 1 || gotConnects[0] != targetAddr {
		t.Fatalf("gateway CONNECTs = %v, want exact pinned %s", gotConnects, targetAddr)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("operator:secret"))
	if len(gotAuthorization) != 1 || gotAuthorization[0] != wantAuth {
		t.Fatal("the configured proxy did not receive its authentication")
	}
	seen, _ := recorder.requests()
	if len(seen) != 1 || seen[0] != "GET target.test:"+targetPort+"/" {
		t.Fatalf("recording proxy requests = %v", seen)
	}
}

func TestCaptureUpstreamProxyValidation(t *testing.T) {
	for _, raw := range []string{"", "http://gateway:3128", "http://gateway:3128/ignored-path?ignored=yes#ignored", "https://gateway", "socks5://user:pass@gateway:1080"} {
		pol := &EgressPolicy{}
		if err := SetCaptureUpstreamProxy(pol, raw); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
	for _, raw := range []string{"nonsense", "ftp://user:secret@gateway:21", "http://user:secret@", "http://user:secret@:3128", "http://", "http://gateway:bad", "http:\x00//gateway", strings.Repeat("h", 4097) + "://gateway"} {
		if err := SetCaptureUpstreamProxy(&EgressPolicy{}, raw); err == nil {
			t.Errorf("%q was accepted", raw)
		} else if strings.Contains(err.Error(), "secret") {
			t.Fatalf("validation error disclosed credentials: %v", err)
		}
	}
}

func TestCaptureValidationIncludesUpstreamProxy(t *testing.T) {
	ca, _ := testCert(t, true)
	for _, raw := range []string{"", "http://gateway:3128", "socks5://gateway:1080"} {
		if err := validateCapture(&ExecCapture{CACertPEM: ca, Token: "token-1", UpstreamProxy: raw}); err != nil {
			t.Errorf("%q: %v", raw, err)
		}
	}
	if err := validateCapture(&ExecCapture{CACertPEM: ca, Token: "token-1", UpstreamProxy: "file:///tmp/socket"}); err == nil || !errors.Is(err, ErrBadRequest) {
		t.Fatalf("invalid route validation = %v, want ErrBadRequest", err)
	}
}

func TestCaptureUpstreamProxyNoDirectFallback(t *testing.T) {
	dead, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := dead.Addr().String()
	_ = dead.Close()
	direct, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	directUsed := make(chan struct{}, 1)
	go func() {
		conn, err := direct.Accept()
		if err == nil {
			directUsed <- struct{}{}
			_ = conn.Close()
		}
	}()
	pol := &EgressPolicy{}
	if err := SetCaptureUpstreamProxy(pol, "http://"+proxyAddr); err != nil {
		t.Fatal(err)
	}
	target, portText, _ := net.SplitHostPort(direct.Addr().String())
	port, _ := net.LookupPort("tcp", portText)
	if _, err := pol.dialPinnedAddr(context.Background(), "target.test", port, mustAddr(target), "http"); err == nil {
		t.Fatal("an unavailable configured proxy was bypassed")
	}
	select {
	case <-directUsed:
		t.Fatal("proxy failure fell back to the live direct target")
	default:
	}
	pol.Reload = func(context.Context) (*EgressPolicy, error) {
		fresh, err := NewEgressPolicy("capture-route", []string{"other.test"}, nil, nil)
		if err != nil {
			return nil, err
		}
		fresh.Resolver = fixedResolver(map[string]string{"other.test": "10.20.30.40"})
		return fresh, nil
	}
	fresh, err := pol.current(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.dialPinnedAddr(context.Background(), "other.test", 80, mustAddr("10.20.30.40"), "http"); err == nil {
		t.Fatal("a scope refresh silently discarded the configured proxy route")
	}
}

func TestCaptureUpstreamHTTPSProxyTLSVerificationModes(t *testing.T) {
	gateway := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Error("HTTPS proxy received a non-CONNECT request")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	gateway.Config.ErrorLog = log.New(io.Discard, "", 0)
	gateway.StartTLS()
	defer gateway.Close()
	gatewayURL, _ := url.Parse(gateway.URL)
	gatewayAddr := gatewayURL.Host
	probe, err := net.DialTimeout("tcp", gatewayAddr, time.Second)
	if err != nil {
		t.Fatalf("TLS proxy fixture is not accepting connections: %v", err)
	}
	_ = probe.Close()
	proxyURL := "https://" + gatewayAddr + "/ignored"

	policy := &EgressPolicy{}
	if err := SetCaptureUpstreamProxyTLS(policy, proxyURL, false); err != nil {
		t.Fatal(err)
	}
	if conn, err := policy.dialPinnedAddr(context.Background(), "target.test", 80, mustAddr("10.20.30.40"), "http"); err == nil || !strings.Contains(err.Error(), "TLS handshake failed") {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("untrusted private proxy certificate result: conn=%v err=%v", conn, err)
	}

	if err := SetCaptureUpstreamProxyTLS(policy, proxyURL, true); err != nil {
		t.Fatal(err)
	}
	conn, err := policy.dialPinnedAddr(context.Background(), "target.test", 80, mustAddr("10.20.30.40"), "http")
	if err != nil {
		t.Fatalf("explicit private-proxy-CA opt-out did not preserve HTTPS proxy support: %v", err)
	}
	_ = conn.Close()
}

func TestCaptureUpstreamNegotiationHasIndependentSetupBound(t *testing.T) {
	for _, scheme := range []string{"https", "socks5"} {
		t.Run(scheme, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			accepted := make(chan net.Conn, 1)
			go func() {
				conn, err := ln.Accept()
				if err == nil {
					accepted <- conn
				}
			}()
			proxyURL, _ := url.Parse(scheme + "://" + ln.Addr().String())
			// WithCancel deliberately has no caller deadline. The short fixture
			// bound stands in for the production bound, so failure before the fix
			// is quick and can still be cancelled during cleanup.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			result := make(chan error, 1)
			go func() {
				conn, err := dialCaptureUpstreamProxyBound(ctx, proxyURL, "tcp", "10.20.30.40:80", true, 100*time.Millisecond)
				if conn != nil {
					_ = conn.Close()
				}
				result <- err
			}()
			var serverConn net.Conn
			select {
			case serverConn = <-accepted:
				defer serverConn.Close()
			case <-time.After(time.Second):
				t.Fatal("proxy did not receive a connection")
			}
			select {
			case err := <-result:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("stalled %s negotiation returned %v, want context.DeadlineExceeded", scheme, err)
				}
			case <-time.After(500 * time.Millisecond):
				t.Fatalf("stalled %s negotiation outlived its independent setup bound", scheme)
			}
		})
	}
}

func TestCaptureUpstreamErrorPreservesCauseClassification(t *testing.T) {
	timeoutCause := fmt.Errorf("proxy negotiation: %w", os.ErrDeadlineExceeded)
	if err := captureUpstreamError(context.Background(), timeoutCause, "cannot connect"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("socket deadline returned %v, want context.DeadlineExceeded", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := captureUpstreamError(ctx, timeoutCause, "cannot connect"); !errors.Is(err, context.Canceled) {
		t.Fatalf("earlier cancellation returned %v, want context.Canceled", err)
	}
	if err := captureUpstreamError(context.Background(), errors.New("connection refused"), "cannot connect"); err == nil || err.Error() != "capture upstream proxy: cannot connect" {
		t.Fatalf("unrelated cause returned %v, want generic proxy error", err)
	}
}

func TestCaptureUpstreamSOCKS5CancellationClosesNegotiation(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	proxyURL, _ := url.Parse("socks5://" + ln.Addr().String())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		conn, err := dialCaptureUpstreamProxyBound(ctx, proxyURL, "tcp", "10.20.30.40:80", true, time.Hour)
		if conn != nil {
			_ = conn.Close()
		}
		result <- err
	}()
	select {
	case serverConn := <-accepted:
		defer serverConn.Close()
	case <-time.After(time.Second):
		t.Fatal("SOCKS5 proxy did not receive a connection")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("stalled SOCKS5 cancellation returned %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("stalled SOCKS5 negotiation ignored caller cancellation")
	}
}

func TestCaptureUpstreamProxyCancellationClosesCONNECT(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	requestSeen := make(chan error, 1)
	done := make(chan struct{})
	defer close(done)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			requestSeen <- err
			return
		}
		defer func() {
			<-done
			_ = conn.Close()
		}()
		_, err = http.ReadRequest(bufio.NewReader(conn))
		requestSeen <- err
	}()
	pol := &EgressPolicy{}
	if err := SetCaptureUpstreamProxy(pol, "http://"+ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		conn, err := pol.dialPinnedAddr(ctx, "target.test", 80, mustAddr("10.20.30.40"), "http")
		if err == nil {
			ch := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, conn)
				close(ch)
			}()
			select {
			case <-ch:
			case <-time.After(2 * time.Second):
				_ = conn.Close()
			}
		}
		result <- err
	}()
	select {
	case err := <-requestSeen:
		if err != nil {
			t.Fatalf("proxy could not read CONNECT: %v", err)
		}
	case err := <-result:
		t.Fatalf("CONNECT returned before the proxy observed a request: %v", err)
	case <-time.After(time.Second):
		t.Fatal("proxy never saw the CONNECT")
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled proxy handshake returned %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("cancelled request remained in the proxy CONNECT handshake")
	}
}

func TestCaptureUpstreamCONNECTPayloadReadsAreNotOneByte(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	payload := strings.Repeat("tunneled-payload-", 8)
	payloadWritten := make(chan struct{})
	proxyResult := make(chan error, 1)
	serverDone := make(chan struct{})
	defer close(serverDone)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			proxyResult <- err
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err == nil {
			_ = req.Body.Close()
			response := "HTTP/1.1 200 Connection Established\r\n\r\n" + payload
			_, err = io.WriteString(conn, response)
		}
		close(payloadWritten)
		proxyResult <- err
		<-serverDone
	}()
	proxyURL, _ := url.Parse("http://" + ln.Addr().String())
	conn, err := dialCaptureUpstreamProxyBound(context.Background(), proxyURL, "tcp", "10.20.30.40:80", false, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	<-payloadWritten
	if err := <-proxyResult; err != nil {
		t.Fatalf("proxy handshake failed: %v", err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	maxRead := 0
	for offset := 0; offset < len(got); {
		n, err := conn.Read(got[offset:])
		if n > maxRead {
			maxRead = n
		}
		offset += n
		if err != nil {
			t.Fatalf("tunneled payload read ended after %d bytes: %v", offset, err)
		}
	}
	if string(got) != payload {
		t.Fatalf("tunneled payload = %q, want %q", got, payload)
	}
	if maxRead <= 1 {
		t.Fatalf("every tunneled payload read returned at most one byte (maximum %d)", maxRead)
	}
}

type closeWriteWitness struct {
	net.Conn
	called bool
}

func (c *closeWriteWitness) CloseWrite() error {
	c.called = true
	return nil
}

func TestBufferedConnDelegatesCloseWrite(t *testing.T) {
	witness := &closeWriteWitness{}
	if err := (&bufferedConn{Conn: witness, r: bufio.NewReader(strings.NewReader(""))}).CloseWrite(); err != nil || !witness.called {
		t.Fatalf("CloseWrite delegated=%t, err=%v", witness.called, err)
	}
}

func mustAddr(raw string) (addr netip.Addr) {
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		panic(err)
	}
	return addr
}
