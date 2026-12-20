package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// startEcho runs a TCP server that echoes every connection and returns its
// address.
func startEcho(t *testing.T) string {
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
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// startSlammer accepts connections and closes them at once, so an HTTP round
// trip over one fails.
func startSlammer(t *testing.T) string {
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
			_ = c.Close()
		}
	}()
	return ln.Addr().String()
}

// serveHTTPProxy serves ep's HTTP side on a loopback port and returns it.
func serveHTTPProxy(t *testing.T, ep *EgressProxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: ep, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

// serveSOCKS serves ep's SOCKS5 side on a loopback port and returns it.
func serveSOCKS(t *testing.T, ep *EgressProxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = ep.ServeSOCKS5(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

// connectVia sends CONNECT target through the HTTP proxy at proxyAddr and
// returns the status and, on 200, the tunnel.
func connectVia(t *testing.T, proxyAddr, target string) (int, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, c, br
}

// pingTunnel writes "ping" through a tunnel to an echo server, reads it back
// and closes the tunnel.
func pingTunnel(t *testing.T, c net.Conn, r io.Reader) {
	t.Helper()
	if _, err := io.WriteString(c, "ping"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(r, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	_ = c.Close()
}

// socks5Connect runs a SOCKS5 CONNECT to ip:port through proxyAddr and
// returns the reply code and the connection.
func socks5Connect(t *testing.T, proxyAddr string, ip netip.Addr, port int) (byte, net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(br, sel[:]); err != nil || sel != [2]byte{0x05, 0x00} {
		t.Fatalf("method selection = %v, %v", sel, err)
	}
	a4 := ip.As4()
	req := []byte{0x05, 0x01, 0x00, 0x01, a4[0], a4[1], a4[2], a4[3], byte(port >> 8), byte(port)}
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(br, rep[:]); err != nil {
		t.Fatal(err)
	}
	return rep[1], c, br
}

// waitEgressLines waits until the audit file has n lines (the relay logs after
// the connection ends) and returns them.
func waitEgressLines(t *testing.T, path string, n int) []string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		lines := egressLogLines(t, path)
		if len(lines) >= n {
			if len(lines) != n {
				t.Fatalf("lines = %d, want %d: %q", len(lines), n, lines)
			}
			return lines
		}
		if time.Now().After(deadline) {
			t.Fatalf("lines = %d after 10s, want %d: %q", len(lines), n, lines)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// reasonPolicy is a policy for in.example (resolving to 203.0.113.10) and
// 203.0.113.0/24 whose
// dialer sends every connection to dialTo, logging to a fresh audit file.
func reasonPolicy(t *testing.T, dialTo string) (*EgressPolicy, *EgressLogger, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-px", logFile, io.Discard)
	t.Cleanup(logger.Close)
	pol, err := NewEgressPolicy("t-px", []string{"in.example"}, []string{"203.0.113.0/24"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	}
	pol.Dialer = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", dialTo)
	}
	return pol, logger, logFile
}

// reloadingTo makes pol refresh itself through Reload, answering with a copy
// of pol (reloadErr nil) or failing with reloadErr.
func reloadingTo(pol *EgressPolicy, reloadErr error) {
	fresh := *pol
	pol.Reload = func(context.Context) (*EgressPolicy, error) {
		if reloadErr != nil {
			return nil, reloadErr
		}
		return &fresh, nil
	}
}

// TestEgressProxyReloadFailureReason pins the reason of the record written
// when the policy refresh fails, on CONNECT and on SOCKS5: it is the class of
// the refresh error (other for a plain one), and each has an allow twin with
// the refresh working and no reason.
func TestEgressProxyReloadFailureReason(t *testing.T) {
	cases := []struct {
		name       string
		reloadErr  error
		wantReason string
	}{
		{name: "plain error", reloadErr: errors.New("scope store down"), wantReason: EgressReasonOther},
		{name: "classified error", reloadErr: fmt.Errorf("scope store: %w", ErrEgressUpstream), wantReason: EgressReasonUpstreamError},
	}
	for _, tc := range cases {
		t.Run("connect "+tc.name, func(t *testing.T) {
			pol, logger, logFile := reasonPolicy(t, startEcho(t))
			reloadingTo(pol, tc.reloadErr)
			status, _, _ := connectVia(t, serveHTTPProxy(t, NewEgressProxy(pol)), "in.example:443")
			if status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403", status)
			}
			want := EgressLogEntry{TaskID: "t-px", Host: "in.example", Port: 443, Protocol: "https-connect",
				Decision: "deny", Reason: tc.wantReason, Proxy: logger.ID(), Seq: 1}
			if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
				t.Fatalf("record = %+v, want %+v", got, want)
			}
		})
		t.Run("socks5 "+tc.name, func(t *testing.T) {
			pol, logger, logFile := reasonPolicy(t, startEcho(t))
			reloadingTo(pol, tc.reloadErr)
			code, _, _ := socks5Connect(t, serveSOCKS(t, NewEgressProxy(pol)), netip.MustParseAddr("203.0.113.10"), 443)
			if code != 0x02 {
				t.Fatalf("reply = %#x, want 0x02", code)
			}
			want := EgressLogEntry{TaskID: "t-px", Host: "203.0.113.10", Port: 443, Protocol: "socks5",
				Decision: "deny", Reason: tc.wantReason, Proxy: logger.ID(), Seq: 1}
			if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
				t.Fatalf("record = %+v, want %+v", got, want)
			}
		})
	}

	t.Run("connect refresh ok", func(t *testing.T) {
		pol, logger, logFile := reasonPolicy(t, startEcho(t))
		reloadingTo(pol, nil)
		status, c, br := connectVia(t, serveHTTPProxy(t, NewEgressProxy(pol)), "in.example:443")
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		pingTunnel(t, c, br)
		want := EgressLogEntry{TaskID: "t-px", Host: "in.example", Port: 443, ResolvedIP: "203.0.113.10", Protocol: "https-connect",
			Decision: "allow", Bytes: 8, Proxy: logger.ID(), Seq: 1}
		if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
			t.Fatalf("record = %+v, want %+v", got, want)
		}
	})
	t.Run("socks5 refresh ok", func(t *testing.T) {
		pol, logger, logFile := reasonPolicy(t, startEcho(t))
		reloadingTo(pol, nil)
		code, c, br := socks5Connect(t, serveSOCKS(t, NewEgressProxy(pol)), netip.MustParseAddr("203.0.113.10"), 443)
		if code != 0x00 {
			t.Fatalf("reply = %#x, want 0x00", code)
		}
		pingTunnel(t, c, br)
		want := EgressLogEntry{TaskID: "t-px", Host: "203.0.113.10", Port: 443, ResolvedIP: "203.0.113.10", Protocol: "socks5",
			Decision: "allow", Bytes: 8, Proxy: logger.ID(), Seq: 1}
		if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
			t.Fatalf("record = %+v, want %+v", got, want)
		}
	})
}

// adbPolicy scopes 127.0.0.0/8 and declares ep an ADB endpoint for serial
// dev-1, logging to a fresh audit file.
func adbPolicy(t *testing.T, ep netip.AddrPort) (*EgressPolicy, *EgressLogger, string) {
	t.Helper()
	logFile := filepath.Join(t.TempDir(), "egress.jsonl")
	logger := NewEgressLogger("t-adbr", logFile, io.Discard)
	t.Cleanup(logger.Close)
	pol, err := NewEgressPolicy("t-adbr", nil, []string{"127.0.0.0/8"}, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.ADBEndpoints = []netip.AddrPort{ep}
	pol.ADBSerial = "dev-1"
	return pol, logger, logFile
}

// TestEgressProxyConnectADBReason: CONNECT to a configured ADB endpoint is
// logged deny_adb with reason adb; the twin, CONNECT to another port of the
// same address, is an allow with no reason.
func TestEgressProxyConnectADBReason(t *testing.T) {
	echo := netip.MustParseAddrPort(startEcho(t))
	adbEP := netip.AddrPortFrom(echo.Addr(), 5037)
	t.Run("adb endpoint", func(t *testing.T) {
		pol, logger, logFile := adbPolicy(t, adbEP)
		status, _, _ := connectVia(t, serveHTTPProxy(t, NewEgressProxy(pol)), adbEP.String())
		if status != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", status)
		}
		want := EgressLogEntry{TaskID: "t-adbr", Host: "127.0.0.1", Port: 5037, ResolvedIP: "127.0.0.1", Protocol: "https-connect",
			Decision: "deny_adb", Reason: EgressReasonADB, Proxy: logger.ID(), Seq: 1}
		if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
			t.Fatalf("record = %+v, want %+v", got, want)
		}
	})
	t.Run("other port", func(t *testing.T) {
		pol, logger, logFile := adbPolicy(t, adbEP)
		status, c, br := connectVia(t, serveHTTPProxy(t, NewEgressProxy(pol)), echo.String())
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		pingTunnel(t, c, br)
		want := EgressLogEntry{TaskID: "t-adbr", Host: "127.0.0.1", Port: int(echo.Port()), ResolvedIP: "127.0.0.1", Protocol: "https-connect",
			Decision: "allow", Bytes: 8, Proxy: logger.ID(), Seq: 1}
		if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
			t.Fatalf("record = %+v, want %+v", got, want)
		}
	})
}

// TestEgressProxySOCKSADBReason: over SOCKS5 a refused ADB request (host:kill)
// is logged deny_adb with reason adb; the twin, an allowed host:version, is
// allow_adb with no reason. Bytes: the 13-byte request "0009host:kill"; the
// 16-byte "000chost:version" plus the 12-byte reply "OKAY00040029".
func TestEgressProxySOCKSADBReason(t *testing.T) {
	cases := []struct {
		name, req, wantStatus string
		wantDecision          string
		wantReason            string
		wantBytes             int64
	}{
		{name: "refused", req: "host:kill", wantStatus: "FAIL", wantDecision: "deny_adb", wantReason: EgressReasonADB, wantBytes: 13},
		{name: "allowed", req: "host:version", wantStatus: "OKAY", wantDecision: "allow_adb", wantBytes: 28},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startFilterADB(t)
			ep := netip.MustParseAddrPort(srv.ln.Addr().String())
			pol, logger, logFile := adbPolicy(t, ep)
			code, c, br := socks5Connect(t, serveSOCKS(t, NewEgressProxy(pol)), ep.Addr(), int(ep.Port()))
			if code != 0x00 {
				t.Fatalf("reply = %#x, want 0x00", code)
			}
			sendADB(t, c, tc.req)
			if st := readStatus(t, br); st != tc.wantStatus {
				t.Fatalf("status = %q, want %q", st, tc.wantStatus)
			}
			_ = c.Close()
			want := EgressLogEntry{TaskID: "t-adbr", Host: "127.0.0.1", Port: int(ep.Port()), ResolvedIP: "127.0.0.1", Protocol: "socks5",
				Decision: tc.wantDecision, Reason: tc.wantReason, Bytes: tc.wantBytes, Proxy: logger.ID(), Seq: 1}
			if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
				t.Fatalf("record = %+v, want %+v", got, want)
			}
		})
	}
}

// TestEgressProxyCaptureConnectUpstreamReason: with traffic capture on and the
// recording proxy down, an allowed CONNECT is logged error with reason
// upstream_error; the twin, with the recorder up, is an allow with no reason.
func TestEgressProxyCaptureConnectUpstreamReason(t *testing.T) {
	echo := netip.MustParseAddrPort(startEcho(t))
	target := net.JoinHostPort("allowed.example", strconv.Itoa(int(echo.Port())))
	t.Run("recorder down", func(t *testing.T) {
		pol, logFile := captureTestPolicy(t)
		dead, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		deadAddr := dead.Addr().String()
		_ = dead.Close()
		leg1 := NewEgressProxy(pol)
		leg1.Capture = &CaptureChain{Upstream: deadAddr, DirectPort: DefaultCaptureDirectPort, Token: testCaptureToken}
		status, _, _ := connectVia(t, serveHTTPProxy(t, leg1), target)
		if status != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", status)
		}
		want := EgressLogEntry{TaskID: "cap-1", Host: "allowed.example", Port: int(echo.Port()), ResolvedIP: "127.0.0.1", Protocol: "https-connect",
			Decision: EgressDecisionError, Reason: EgressReasonUpstreamError, Proxy: pol.Logger.ID(), Seq: 1}
		if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
			t.Fatalf("record = %+v, want %+v", got, want)
		}
	})
	t.Run("recorder up", func(t *testing.T) {
		pol, logFile := captureTestPolicy(t)
		client, _, _ := captureChain(t, pol)
		pu, err := client.Transport.(*http.Transport).Proxy(&http.Request{})
		if err != nil {
			t.Fatal(err)
		}
		status, c, br := connectVia(t, pu.Host, target)
		if status != http.StatusOK {
			t.Fatalf("status = %d, want 200", status)
		}
		pingTunnel(t, c, br)
		lines := waitEgressLines(t, logFile, 2)
		var leg1 []EgressLogEntry
		for _, l := range lines {
			if e := decodeEgressLine(t, l); e.Protocol == "https-connect" {
				e.Seq = 0 // the direct leg shares the logger; its record may come first
				leg1 = append(leg1, e)
			}
		}
		want := EgressLogEntry{TaskID: "cap-1", Host: "allowed.example", Port: int(echo.Port()), ResolvedIP: "127.0.0.1", Protocol: "https-connect",
			Decision: "allow", Bytes: 8, Proxy: pol.Logger.ID()}
		if len(leg1) != 1 || leg1[0] != want {
			t.Fatalf("leg-1 records = %+v, want [%+v]", leg1, want)
		}
	})
}

// TestEgressProxyPlainHTTPUpstreamReason: a plain-HTTP request whose upstream
// closes without answering is logged error with reason upstream_error. Its
// allow twin is TestEgressLogAllowHasNoReason.
func TestEgressProxyPlainHTTPUpstreamReason(t *testing.T) {
	pol, logger, logFile := reasonPolicy(t, startSlammer(t))
	proxyAddr := serveHTTPProxy(t, NewEgressProxy(pol))
	c, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "GET http://in.example/ HTTP/1.1\r\nHost: in.example\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	want := EgressLogEntry{TaskID: "t-px", Host: "in.example", Port: 80, ResolvedIP: "203.0.113.10", Protocol: "http",
		Decision: EgressDecisionError, Reason: EgressReasonUpstreamError, Proxy: logger.ID(), Seq: 1}
	if got := decodeEgressLine(t, waitEgressLines(t, logFile, 1)[0]); got != want {
		t.Fatalf("record = %+v, want %+v", got, want)
	}
}
