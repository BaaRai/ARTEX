// Command artex-adb-relay is the worker-side TCP relay for Android Debug
// Bridge traffic. It listens on a loopback address inside the task worker and,
// for every accepted connection, opens one SOCKS5 CONNECT through the task
// egress proxy (ALL_PROXY) to a single configured ADB endpoint (ip:port). An
// adb client in the worker then uses 127.0.0.1:<listen port> as its ADB server
// socket (ADB_SERVER_SOCKET=tcp:127.0.0.1:<port>), so every ADB byte passes
// the task egress policy and its audit log while the worker keeps no direct
// route to the endpoint.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	dialTimeout = 10 * time.Second
)

func main() {
	listen := flag.String("listen", "127.0.0.1:5037", "loopback address to listen on")
	endpointArg := flag.String("endpoint", os.Getenv("ARTEX_ADB_ENDPOINT"), "ADB endpoint ip:port to tunnel to")
	proxyArg := flag.String("proxy", "", "SOCKS5 proxy URL (default: ALL_PROXY)")
	flag.Parse()

	if err := validateListen(*listen); err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay:", err)
		os.Exit(2)
	}
	endpoint, err := parseEndpoint(*endpointArg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay:", err)
		os.Exit(2)
	}
	proxyAddr, err := resolveProxy(*proxyArg, os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay:", err)
		os.Exit(2)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "artex-adb-relay: listen:", err)
		os.Exit(1)
	}
	defer ln.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	fmt.Fprintf(os.Stderr, "artex-adb-relay: listening on %s -> %s via %s\n", ln.Addr(), endpoint, proxyAddr)
	acceptLoop(ln, endpoint, proxyAddr)
}

func validateListen(addr string) error {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	ip, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil || !ip.IsLoopback() {
		return fmt.Errorf("listen address %q must be a loopback IP (127.0.0.1 or ::1)", addr)
	}
	return nil
}

func parseEndpoint(raw string) (netip.AddrPort, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.AddrPort{}, errors.New("no ADB endpoint: set -endpoint or ARTEX_ADB_ENDPOINT to ip:port")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q is not ip:port", s)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q must be an IP literal (no hostname)", s)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return netip.AddrPort{}, fmt.Errorf("ADB endpoint %q has an invalid port", s)
	}
	return netip.AddrPortFrom(addr.Unmap().WithZone(""), uint16(port)), nil
}

func resolveProxy(flagValue string, getenv func(string) string) (string, error) {
	raw := strings.TrimSpace(flagValue)
	if raw == "" {
		raw = strings.TrimSpace(getenv("ALL_PROXY"))
	}
	if raw == "" {
		raw = strings.TrimSpace(getenv("all_proxy"))
	}
	if raw == "" {
		return "", errors.New("ALL_PROXY is not set")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return "", errors.New("ALL_PROXY is not a socks5h://host:port address")
	}
	if s := strings.ToLower(u.Scheme); s != "socks5h" && s != "socks5" {
		return "", fmt.Errorf("ALL_PROXY scheme %q is not socks5h", u.Scheme)
	}
	port := u.Port()
	if port == "" {
		port = "1080"
	}
	return net.JoinHostPort(u.Hostname(), port), nil
}

func acceptLoop(ln net.Listener, endpoint netip.AddrPort, proxyAddr string) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go handleConn(conn, endpoint, proxyAddr)
	}
}

func handleConn(client net.Conn, endpoint netip.AddrPort, proxyAddr string) {
	defer client.Close()
	up, err := dialThroughProxy(proxyAddr, endpoint, dialTimeout)
	if err != nil {
		fmt.Fprintf(os.Stderr, "artex-adb-relay: connect %s via %s: %v\n", endpoint, proxyAddr, err)
		return
	}
	defer up.Close()
	relayBidirectional(client, up)
}

// dialThroughProxy opens one SOCKS5 CONNECT (RFC 1928, no authentication) to
// endpoint through the task egress proxy. The proxy decides whether the exact
// destination is allowed; a refusal closes the connection.
func dialThroughProxy(proxyAddr string, endpoint netip.AddrPort, timeout time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	_ = c.SetDeadline(deadline)
	fail := func(err error) (net.Conn, error) {
		_ = c.Close()
		return nil, err
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return fail(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return fail(errors.New("proxy refused SOCKS5 no-auth method"))
	}
	addr := endpoint.Addr().Unmap()
	req := []byte{0x05, 0x01, 0x00}
	if addr.Is4() {
		b := addr.As4()
		req = append(req, 0x01)
		req = append(req, b[:]...)
	} else {
		b := addr.As16()
		req = append(req, 0x04)
		req = append(req, b[:]...)
	}
	req = binary.BigEndian.AppendUint16(req, endpoint.Port())
	if _, err := c.Write(req); err != nil {
		return fail(err)
	}
	if _, err := io.ReadFull(c, buf); err != nil {
		return fail(err)
	}
	if buf[0] != 0x05 {
		return fail(errors.New("invalid SOCKS5 reply"))
	}
	if buf[1] != 0x00 {
		return fail(fmt.Errorf("SOCKS5 CONNECT refused (reply %d)", buf[1]))
	}
	// Drain the variable-length bind address of the success reply.
	var addrLen int
	switch buf[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		l, err := readByte(c)
		if err != nil {
			return fail(err)
		}
		addrLen = int(l)
	default:
		return fail(errors.New("invalid SOCKS5 reply address type"))
	}
	if _, err := io.ReadFull(c, make([]byte, addrLen+2)); err != nil {
		return fail(err)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

func readByte(c net.Conn) (byte, error) {
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return 0, err
	}
	return b[0], nil
}

func relayBidirectional(client, upstream net.Conn) {
	done := make(chan struct{}, 2)
	copyFn := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go copyFn(upstream, client)
	go copyFn(client, upstream)
	<-done
	<-done
}
