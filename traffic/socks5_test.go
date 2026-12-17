package traffic

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"golang.org/x/net/proxy"
)

// socksTestServer starts an HTTP server answering "hello" and returns it.
func socksTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "hello")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// socksHTTPClient returns an http.Client whose transport dials every target
// through the SOCKS5 listener at addr.
func socksHTTPClient(t *testing.T, addr string) *http.Client {
	t.Helper()
	dialer, err := proxy.SOCKS5("tcp", addr, nil, proxy.Direct)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, target string) (net.Conn, error) {
				return dialer.Dial(network, target)
			},
		},
	}
}

// TestSocksServerConnectDirect verifies a plain CONNECT: an HTTP client reaches
// a server through the listener with no upstream configured.
func TestSocksServerConnectDirect(t *testing.T) {
	srv := socksTestServer(t)
	ss, err := OpenSocks("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ss.Serve()
	t.Cleanup(func() { ss.Close() })

	resp, err := socksHTTPClient(t, ss.Addr()).Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello\n" {
		t.Fatalf("got %q, want %q", body, "hello\n")
	}
}

// TestSocksServerUserPassAuth verifies the 0x02 auth sub-negotiation completes
// and a subsequent CONNECT succeeds.
func TestSocksServerUserPassAuth(t *testing.T) {
	srv := socksTestServer(t)
	ss, err := OpenSocks("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ss.Serve()
	t.Cleanup(func() { ss.Close() })

	c, err := net.Dial("tcp", ss.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Greeting offering only user/pass (0x02).
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if buf[1] != 0x02 {
		t.Fatalf("expected method 0x02, got 0x%02x", buf[1])
	}
	// User/pass sub-negotiation: 0x01 | ULEN | USER | PLEN | PASS.
	cred := []byte{0x01, 4, 'u', 's', 'e', 'r', 4, 'p', 'a', 's', 's'}
	if _, err := c.Write(cred); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	if buf[1] != 0x00 {
		t.Fatalf("expected auth status 0x00, got 0x%02x", buf[1])
	}
	// CONNECT to the test server (IPv4 ATYP), then a raw HTTP request.
	host := srv.Listener.Addr().(*net.TCPAddr)
	if err := writeSocksConnect(c, host.IP.To4(), uint16(host.Port)); err != nil {
		t.Fatal(err)
	}
	rep, err := readSocksReply(c)
	if err != nil {
		t.Fatal(err)
	}
	if rep != 0x00 {
		t.Fatalf("expected reply 0x00, got 0x%02x", rep)
	}
	// Ask for one response byte-set with a minimal request; read until EOF is
	// not required — just confirm the tunnel carries data.
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Header.Set("Connection", "close")
	if err := req.Write(c); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("no response bytes through the authenticated tunnel")
	}
}

// TestSocksServerUnsupportedCommand verifies BIND answers "command not supported".
func TestSocksServerUnsupportedCommand(t *testing.T) {
	ss, err := OpenSocks("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ss.Serve()
	t.Cleanup(func() { ss.Close() })

	c, err := net.Dial("tcp", ss.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil {
		t.Fatal(err)
	}
	// BIND = 0x02, IPv4 127.0.0.1:80.
	if _, err := c.Write([]byte{0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80}); err != nil {
		t.Fatal(err)
	}
	rep, err := readSocksReply(c)
	if err != nil {
		t.Fatal(err)
	}
	if rep != 0x07 {
		t.Fatalf("expected 0x07 (command not supported), got 0x%02x", rep)
	}
}

// TestSocksServerViaHTTPUpstream verifies the upstream hook: with an upstream
// configured, connections are dialed through that HTTP CONNECT proxy.
func TestSocksServerViaHTTPUpstream(t *testing.T) {
	target := socksTestServer(t)

	// Minimal HTTP CONNECT proxy: hijack, answer 200, then relay.
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go handleConnectProxy(c)
		}
	}()

	upURL := &url.URL{Scheme: "http", Host: up.Addr().String()}
	ss, err := OpenSocks("127.0.0.1:0", func() *url.URL { return upURL })
	if err != nil {
		t.Fatal(err)
	}
	go ss.Serve()
	t.Cleanup(func() { ss.Close() })

	resp, err := socksHTTPClient(t, ss.Addr()).Get(target.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != "hello\n" {
		t.Fatalf("got %q, want %q", body, "hello\n")
	}
}

// handleConnectProxy serves one CONNECT request on an already-accepted conn.
func handleConnectProxy(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != "CONNECT" {
		return
	}
	upstream, err := net.Dial("tcp", req.Host)
	if err != nil {
		c.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer upstream.Close()
	if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(upstream, br); done <- struct{}{} }()
	go func() { io.Copy(c, upstream); done <- struct{}{} }()
	<-done
}

// --- raw-protocol helpers ---------------------------------------------------

func writeSocksConnect(c net.Conn, ip4 net.IP, port uint16) error {
	req := []byte{0x05, 0x01, 0x00, 0x01}
	req = append(req, ip4...)
	req = append(req, byte(port>>8), byte(port))
	_, err := c.Write(req)
	return err
}

func readSocksReply(c net.Conn) (byte, error) {
	buf := make([]byte, 10)
	if _, err := io.ReadFull(c, buf); err != nil {
		return 0, err
	}
	return buf[1], nil
}

// TestSocksUDPHeaderRoundTrip verifies socksUDPHeader and parseSocksUDPHeader
// agree on IPv4, domain and IPv6 targets and preserve the payload.
func TestSocksUDPHeaderRoundTrip(t *testing.T) {
	payload := []byte("ping")
	for _, dst := range []string{"1.1.1.1:53", "example.com:53", "[::1]:5353"} {
		enc := socksUDPHeader(dst, payload)
		got, data, err := parseSocksUDPHeader(enc)
		if err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		if got != dst {
			t.Errorf("round-trip %s -> %s", dst, got)
		}
		if string(data) != string(payload) {
			t.Errorf("%s: payload %q != %q", dst, data, payload)
		}
	}
}

// TestSocksServerUDPAssociateDirect verifies UDP ASSOCIATE with no upstream: a
// SOCKS5-UDP-headered datagram sent to the relay is unwrapped, forwarded to the
// target, and the target's reply is returned to the client as a plain datagram.
func TestSocksServerUDPAssociateDirect(t *testing.T) {
	// UDP echo target.
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := echo.ReadFrom(buf)
			if err != nil {
				return
			}
			echo.WriteTo(buf[:n], addr)
		}
	}()

	ss, err := OpenSocks("127.0.0.1:0", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ss.Serve()
	t.Cleanup(func() { ss.Close() })

	// Control connection: greeting, then UDP ASSOCIATE (cmd 0x03) with BND 0.0.0.0:0.
	c, err := net.Dial("tcp", ss.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 2)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("expected reply 0x00, got 0x%02x", rep[1])
	}
	// The reply binds the relay socket: ATYP=IPv4 at rep[3], addr rep[4:8], port rep[8:10].
	relayAddr := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}

	// Send a headered datagram to the relay, targeting the echo server.
	echoAddr := echo.LocalAddr().(*net.UDPAddr)
	uc, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	uc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := uc.Write(socksUDPHeader(echoAddr.String(), []byte("udp-hello"))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1500)
	n, _, err := uc.ReadFrom(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "udp-hello" {
		t.Fatalf("echo got %q, want %q", buf[:n], "udp-hello")
	}
}
func TestIsPrivateHost(t *testing.T) {
	cases := []struct {
		dst  string
		want bool
	}{
		{"172.22.0.4:8799", true},
		{"192.168.1.1:80", true},
		{"10.0.0.1:443", true},
		{"127.0.0.1:8080", true},
		{"169.254.1.1:80", true},
		{"1.1.1.1:80", false},
		{"8.8.8.8:53", false},
		{"acme.com:443", false},
	}
	for _, c := range cases {
		if got := isPrivateHost(c.dst); got != c.want {
			t.Errorf("isPrivateHost(%q) = %v, want %v", c.dst, got, c.want)
		}
	}
}
