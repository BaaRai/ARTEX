//go:build unix

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
)

// runUDPBridge lets unmodified UDP tooling (snmpget, dig) reach an in-scope
// target through the per-task egress proxy's SOCKS5 UDP ASSOCIATE relay. The
// worker has CAP_DROP ALL and a read-only rootfs, so no transparent
// (iptables/tun) redirect is possible; this is a pure-userspace loopback bridge
// instead.
//
// Usage: artex-udp-bridge <local_bind> <target_host:port>
// Example:
//
//	artex-udp-bridge 127.0.0.1:1161 185.238.183.191:161 &
//	snmpget -v2c -c public 127.0.0.1:1161 1.3.6.1.2.1.1.1.0
//
// The bridge forwards every datagram sent to <local_bind> to <target> through
// the proxy, and returns replies to the sender. Scope is still enforced by the
// proxy: an out-of-scope target is dropped there, so the tool simply times out.
func runUDPBridge(localBind, target string) int {
	proxyHP := socksProxyHostPort()
	if proxyHP == "" {
		fmt.Fprintln(os.Stderr, "udp-bridge: no ALL_PROXY/all_proxy set; cannot find egress proxy")
		return 2
	}
	thost, tport, err := splitHostPortStrict(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp-bridge: bad target %q: %v\n", target, err)
		return 2
	}

	laddr, err := net.ResolveUDPAddr("udp", localBind)
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp-bridge: bad local bind %q: %v\n", localBind, err)
		return 2
	}
	lconn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp-bridge: listen %s: %v\n", localBind, err)
		return 1
	}
	defer lconn.Close()

	ctrl, relayAddr, err := socksUDPAssociate(proxyHP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp-bridge: SOCKS5 UDP associate via %s: %v\n", proxyHP, err)
		return 1
	}
	defer ctrl.Close()

	relayConn, err := net.DialUDP("udp", nil, relayAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp-bridge: dial relay %s: %v\n", relayAddr, err)
		return 1
	}
	defer relayConn.Close()

	fmt.Fprintf(os.Stderr, "udp-bridge: %s -> (proxy %s) -> %s ready\n", localBind, proxyHP, target)

	// Track the local tool's source address so replies route back to it.
	appAddrCh := make(chan *net.UDPAddr, 1)
	var appAddr *net.UDPAddr

	// local tool -> relay (wrap with SOCKS5 UDP header addressed to target)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, src, rerr := lconn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			select {
			case appAddrCh <- src:
			default:
			}
			if _, werr := relayConn.Write(encodeSOCKSUDP(thost, tport, buf[:n])); werr != nil {
				return
			}
		}
	}()

	// relay -> local tool (strip SOCKS5 UDP header)
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, rerr := relayConn.Read(buf)
			if rerr != nil {
				return
			}
			select {
			case appAddr = <-appAddrCh:
			default:
			}
			_, _, payload, ok := parseSOCKSUDP(buf[:n])
			if !ok || appAddr == nil {
				continue
			}
			_, _ = lconn.WriteToUDP(payload, appAddr)
		}
	}()

	// Run until a signal arrives or the control connection drops (which tears
	// the relay association down on the proxy side).
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	ctrlClosed := make(chan struct{})
	go func() {
		b := make([]byte, 64)
		for {
			if _, err := ctrl.Read(b); err != nil {
				close(ctrlClosed)
				return
			}
		}
	}()
	select {
	case <-sigCh:
	case <-ctrlClosed:
		fmt.Fprintln(os.Stderr, "udp-bridge: proxy closed the association")
	}
	return 0
}

// socksProxyHostPort extracts host:port from ALL_PROXY/all_proxy (socks5h://h:p).
func socksProxyHostPort() string {
	raw := os.Getenv("ALL_PROXY")
	if raw == "" {
		raw = os.Getenv("all_proxy")
	}
	if raw == "" {
		return ""
	}
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	raw = strings.TrimSuffix(raw, "/")
	if host, port, err := net.SplitHostPort(raw); err == nil && host != "" && port != "" {
		return net.JoinHostPort(host, port)
	}
	return ""
}

func splitHostPortStrict(hp string) (string, int, error) {
	host, ps, err := net.SplitHostPort(hp)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, fmt.Errorf("invalid port %q", ps)
	}
	if host == "" {
		return "", 0, fmt.Errorf("empty host")
	}
	return host, port, nil
}

// socksUDPAssociate performs the SOCKS5 greeting and UDP ASSOCIATE handshake and
// returns the still-open control connection plus the relay UDP address to use.
func socksUDPAssociate(proxyHP string) (net.Conn, *net.UDPAddr, error) {
	c, err := net.Dial("tcp", proxyHP)
	if err != nil {
		return nil, nil, err
	}
	// Greeting: VER=5, 1 method, NO AUTH.
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, nil, err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil || resp[0] != 0x05 || resp[1] != 0x00 {
		c.Close()
		return nil, nil, fmt.Errorf("SOCKS5 auth negotiation failed")
	}
	// Request: VER=5, CMD=3 (UDP ASSOCIATE), RSV=0, ATYP=1, 0.0.0.0:0.
	if _, err := c.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		c.Close()
		return nil, nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		c.Close()
		return nil, nil, err
	}
	if head[1] != 0x00 {
		c.Close()
		return nil, nil, fmt.Errorf("SOCKS5 UDP associate rejected (REP=%d)", head[1])
	}
	var ipBytes []byte
	switch head[3] {
	case 0x01:
		ipBytes = make([]byte, 4)
	case 0x04:
		ipBytes = make([]byte, 16)
	default:
		c.Close()
		return nil, nil, fmt.Errorf("unexpected BND ATYP %d", head[3])
	}
	if _, err := io.ReadFull(c, ipBytes); err != nil {
		c.Close()
		return nil, nil, err
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		c.Close()
		return nil, nil, err
	}
	ip := net.IP(ipBytes)
	// A relay that binds 0.0.0.0 means "reach me at the control-conn host".
	if ip.IsUnspecified() {
		if ra, ok := c.RemoteAddr().(*net.TCPAddr); ok {
			ip = ra.IP
		}
	}
	return c, &net.UDPAddr{IP: ip, Port: int(binary.BigEndian.Uint16(portBuf))}, nil
}

// parseSOCKSUDP / encodeSOCKSUDP mirror the proxy's wire format (RFC 1928 §7).
func parseSOCKSUDP(b []byte) (host string, port int, payload []byte, ok bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 {
		return "", 0, nil, false
	}
	off := 4
	switch b[3] {
	case 0x01:
		if len(b) < off+4+2 {
			return "", 0, nil, false
		}
		host = net.IP(b[off : off+4]).String()
		off += 4
	case 0x04:
		if len(b) < off+16+2 {
			return "", 0, nil, false
		}
		host = net.IP(b[off : off+16]).String()
		off += 16
	case 0x03:
		if len(b) < off+1 {
			return "", 0, nil, false
		}
		l := int(b[off])
		off++
		if len(b) < off+l+2 {
			return "", 0, nil, false
		}
		host = string(b[off : off+l])
		off += l
	default:
		return "", 0, nil, false
	}
	port = int(binary.BigEndian.Uint16(b[off : off+2]))
	off += 2
	return host, port, b[off:], true
}

func encodeSOCKSUDP(host string, port int, payload []byte) []byte {
	hdr := []byte{0, 0, 0}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			hdr = append(hdr, 0x01)
			hdr = append(hdr, v4...)
		} else {
			hdr = append(hdr, 0x04)
			hdr = append(hdr, ip.To16()...)
		}
	} else {
		hdr = append(hdr, 0x03, byte(len(host)))
		hdr = append(hdr, host...)
	}
	hdr = append(hdr, byte(port>>8), byte(port))
	return append(hdr, payload...)
}
