package fingerprint

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// startOrigin stands up an HTTP server and returns its base URL.
func startOrigin(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("origin:" + r.URL.Path))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// startConnectProxy runs a minimal HTTP CONNECT proxy and returns its address.
func startConnectProxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleConnect(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func handleConnect(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	upstream, err := net.Dial("tcp", req.Host)
	if err != nil {
		io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go io.Copy(upstream, conn)
	io.Copy(conn, upstream)
}

// startSOCKS5Proxy runs a minimal SOCKS5 proxy supporting no-auth and
// username/password (RFC 1929) and returns its address.
func startSOCKS5Proxy(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleSOCKS5(conn)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return ln.Addr().String()
}

func handleSOCKS5(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	header := make([]byte, 2)
	if _, err := io.ReadFull(br, header); err != nil {
		return
	}
	if header[0] != 0x05 {
		return
	}
	methods := make([]byte, header[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	chosen := byte(0x00)
	for _, m := range methods {
		if m == 0x02 {
			chosen = 0x02
			break
		}
	}
	if _, err := conn.Write([]byte{0x05, chosen}); err != nil {
		return
	}
	if chosen == 0x02 {
		ver := make([]byte, 1)
		if _, err := io.ReadFull(br, ver); err != nil {
			return
		}
		ulen := make([]byte, 1)
		io.ReadFull(br, ulen)
		user := make([]byte, ulen[0])
		io.ReadFull(br, user)
		plen := make([]byte, 1)
		io.ReadFull(br, plen)
		pass := make([]byte, plen[0])
		io.ReadFull(br, pass)
		conn.Write([]byte{0x01, 0x00})
	}
	reqHeader := make([]byte, 4)
	if _, err := io.ReadFull(br, reqHeader); err != nil {
		return
	}
	var addr string
	switch reqHeader[3] {
	case 0x01:
		ip := make([]byte, 4)
		io.ReadFull(br, ip)
		addr = net.IP(ip).String()
	case 0x03:
		lb := make([]byte, 1)
		io.ReadFull(br, lb)
		domain := make([]byte, lb[0])
		io.ReadFull(br, domain)
		addr = string(domain)
	case 0x04:
		ip := make([]byte, 16)
		io.ReadFull(br, ip)
		addr = net.IP(ip).String()
	default:
		return
	}
	portb := make([]byte, 2)
	io.ReadFull(br, portb)
	addrPort := net.JoinHostPort(addr, strconv.Itoa(int(binary.BigEndian.Uint16(portb))))
	upstream, err := net.Dial("tcp", addrPort)
	if err != nil {
		conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	go io.Copy(upstream, conn)
	io.Copy(conn, upstream)
}

// dialVia builds a client whose transport dials through proxyRaw, performs one
// GET, and returns the body.
func dialVia(t *testing.T, proxyRaw, target string) (string, error) {
	t.Helper()
	tr := Transport(Proxy(proxyRaw), nil, false)
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Get(target)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	return string(b), err
}

func TestProxyHTTPConnect(t *testing.T) {
	origin := startOrigin(t)
	proxy := startConnectProxy(t)
	body, err := dialVia(t, "http://"+proxy, origin)
	if err != nil {
		t.Fatal(err)
	}
	if body != "origin:/" {
		t.Errorf("body = %q, want %q", body, "origin/")
	}
}

func TestProxySOCKS5NoAuth(t *testing.T) {
	origin := startOrigin(t)
	proxy := startSOCKS5Proxy(t)
	body, err := dialVia(t, "socks5://"+proxy, origin)
	if err != nil {
		t.Fatal(err)
	}
	if body != "origin:/" {
		t.Errorf("body = %q, want %q", body, "origin/")
	}
}

func TestProxySOCKS5WithAuth(t *testing.T) {
	origin := startOrigin(t)
	proxy := startSOCKS5Proxy(t)
	body, err := dialVia(t, "socks5://user:pass@"+proxy, origin)
	if err != nil {
		t.Fatal(err)
	}
	if body != "origin:/" {
		t.Errorf("body = %q, want %q", body, "origin/")
	}
}

func TestProxyEmptyMeansDirect(t *testing.T) {
	origin := startOrigin(t)
	body, err := dialVia(t, "", origin)
	if err != nil {
		t.Fatal(err)
	}
	if body != "origin:/" {
		t.Errorf("body = %q, want %q", body, "origin/")
	}
}

func TestProxyUnsupportedScheme(t *testing.T) {
	d := Proxy("ftp://127.0.0.1:21")
	_, err := d(context.Background(), "tcp", "example.com:443")
	if err == nil {
		t.Fatal("expected an error for an unsupported scheme")
	}
	if !strings.Contains(err.Error(), "unsupported proxy scheme") {
		t.Errorf("err = %v, want it to mention unsupported scheme", err)
	}
}

func TestProxyBadURL(t *testing.T) {
	d := Proxy(":://bad proxy")
	_, err := d(context.Background(), "tcp", "example.com:443")
	if err == nil {
		t.Fatal("expected an error for a bad proxy URL")
	}
	if !strings.Contains(err.Error(), "bad proxy") {
		t.Errorf("err = %v, want it to mention bad proxy", err)
	}
}
