package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EgressProxy serves both an HTTP/HTTPS CONNECT proxy and a SOCKS5 TCP proxy
// backed by the same EgressPolicy (allowlist + DNS pinning + JSONL audit log).
type EgressProxy struct {
	Policy *EgressPolicy
	// Capture, when set, sends every HTTP request and CONNECT tunnel the policy
	// allows through the traffic recording proxy instead of dialling the target
	// (see CaptureChain). SOCKS5 is never chained.
	Capture *CaptureChain
	// LogPrefix is put before the protocol of every audit entry; the direct
	// leg of a chained proxy logs "capture-https-connect" and "capture-http".
	LogPrefix  string
	httpServer *http.Server
	httpLn     net.Listener
	socksLn    net.Listener
}

// CaptureChain chains an egress proxy to the traffic recording proxy. The
// egress proxy checks each request against its policy and logs it as before,
// then hands an allowed one to the recording proxy at Upstream, with the
// Proxy-Authorization marker CaptureMarkerUser:DirectPort:Token. The recording
// proxy opens the chain only for a marker with its token, on the first request
// of a connection. It has no destination check: for a marked connection it
// dials no target itself
// but sends the request back through the egress proxy's direct leg on
// DirectPort (the peer address of the marked connection), where the policy
// checks, pins and dials the target again. Every connection to a target is
// still opened by the egress proxy under its policy.
type CaptureChain struct {
	Upstream   string // host:port of the recording proxy on the capture network
	DirectPort int    // port of this proxy's direct leg
	Token      string // the recording proxy's capture token
	// TaskID, when valid, rides in the marker as a fourth field and lets the
	// recording proxy attribute the exchanges to this task.
	TaskID string
	// Dial opens the connection to Upstream; nil uses a net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (c *CaptureChain) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if c.Dial != nil {
		return c.Dial(ctx, "tcp", c.Upstream)
	}
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	return d.DialContext(ctx, "tcp", c.Upstream)
}

// markerPassword is the password of the capture marker:
// <direct port>:<token>[:<task id>]. The task id is attribution only; the
// token is what authenticates the chain.
func (c *CaptureChain) markerPassword() string {
	p := strconv.Itoa(c.DirectPort) + ":" + c.Token
	if id := strings.TrimSpace(c.TaskID); isValidTaskID(id) {
		p += ":" + id
	}
	return p
}

// proxyURL is the recording proxy with the marker as its userinfo, which
// net/http sends as Proxy-Authorization on a plain-HTTP request.
func (c *CaptureChain) proxyURL() *url.URL {
	return &url.URL{Scheme: "http", Host: c.Upstream, User: url.UserPassword(CaptureMarkerUser, c.markerPassword())}
}

// connect opens a CONNECT tunnel to target through the recording proxy.
func (c *CaptureChain) connect(ctx context.Context, target string) (net.Conn, error) {
	conn, err := c.dial(ctx, "tcp", c.Upstream)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	auth := base64.StdEncoding.EncodeToString([]byte(CaptureMarkerUser + ":" + c.markerPassword()))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", target, target, auth); err != nil {
		conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("recording proxy answered CONNECT with %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedConn{Conn: conn, r: br}, nil
}

// bufferedConn reads what a bufio.Reader kept past the CONNECT response first.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// CloseWrite half-closes the underlying TCP connection, as relayBidirectional
// does for a direct upstream.
func (c *bufferedConn) CloseWrite() error {
	if tc, ok := c.Conn.(*net.TCPConn); ok {
		return tc.CloseWrite()
	}
	return nil
}

func (p *EgressProxy) proto(name string) string { return p.LogPrefix + name }

// NewEgressProxy creates an EgressProxy bound to Policy.
func NewEgressProxy(policy *EgressPolicy) *EgressProxy {
	ep := &EgressProxy{Policy: policy}
	ep.httpServer = &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return ep
}

// ServeHTTP handles both HTTP CONNECT tunnels and plain HTTP proxy requests.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	p.handlePlainHTTP(w, r)
}

func splitHostPortDefault(raw string, defaultPort int) (string, int, error) {
	if strings.Contains(raw, ":") {
		h, ps, err := net.SplitHostPort(raw)
		if err == nil {
			port, perr := strconv.Atoi(ps)
			if perr != nil {
				return "", 0, perr
			}
			return h, port, nil
		}
	}
	return strings.TrimPrefix(strings.TrimSuffix(raw, "]"), "["), defaultPort, nil
}

func (p *EgressProxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPortDefault(r.Host, 443)
	if err != nil {
		http.Error(w, "bad CONNECT host", http.StatusBadRequest)
		return
	}
	pol, err := p.Policy.current(r.Context())
	if err != nil {
		p.Policy.logDecision(host, port, "", p.proto("https-connect"), "deny", 0)
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	addr, err := pol.Check(r.Context(), host, port, p.proto("https-connect"))
	if err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	if pol.IsADBEndpoint(addr, port) {
		pol.logDecision(host, port, addr.String(), p.proto("https-connect"), "deny_adb", 0)
		http.Error(w, "egress denied: ADB endpoints are only reachable over filtered SOCKS5", http.StatusForbidden)
		return
	}
	var up net.Conn
	if p.Capture != nil {
		// The policy decides first, exactly as for a direct tunnel; only an
		// allowed target is handed to the recording proxy.
		if up, err = p.Capture.connect(r.Context(), net.JoinHostPort(host, strconv.Itoa(port))); err != nil {
			pol.logDecision(host, port, addr.String(), p.proto("https-connect"), EgressDecisionError, 0)
			http.Error(w, "traffic capture upstream unavailable: "+err.Error(), http.StatusBadGateway)
			return
		}
	} else if up, err = pol.dialPinnedAddr(r.Context(), host, port, addr, p.proto("https-connect")); err != nil {
		http.Error(w, err.Error(), egressErrorStatus(err))
		return
	}
	defer up.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer clientConn.Close()

	_, _ = io.WriteString(clientConn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	n := relayBidirectional(clientConn, buf, up)
	pol.logDecision(host, port, addr.String(), p.proto("https-connect"), "allow", n)
}

func (p *EgressProxy) handlePlainHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Host == "" {
		http.Error(w, "absolute URL required for proxy", http.StatusBadRequest)
		return
	}
	defaultPort := 80
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = 443
	}
	host, port, err := splitHostPortDefault(r.URL.Host, defaultPort)
	if err != nil {
		http.Error(w, "bad target host", http.StatusBadRequest)
		return
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	var tr *http.Transport
	var addr netip.Addr
	if p.Capture != nil && strings.EqualFold(r.URL.Scheme, "http") {
		// The policy decides first; an allowed request goes to the recording
		// proxy, which sends it back through the direct leg.
		if addr, err = p.Policy.Check(r.Context(), host, port, p.proto("http")); err != nil {
			http.Error(w, err.Error(), egressErrorStatus(err))
			return
		}
		tr = &http.Transport{
			Proxy:             http.ProxyURL(p.Capture.proxyURL()),
			DialContext:       p.Capture.dial,
			DisableKeepAlives: true,
		}
	} else {
		var up net.Conn
		if up, addr, err = p.Policy.DialPinned(r.Context(), host, port, p.proto("http")); err != nil {
			http.Error(w, err.Error(), egressErrorStatus(err))
			return
		}
		defer up.Close()
		tr = &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return up, nil
			},
			DisableKeepAlives: true,
		}
	}
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.Policy.logDecision(host, port, addr.String(), p.proto("http"), EgressDecisionError, 0)
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	p.Policy.logDecision(host, port, addr.String(), p.proto("http"), "allow", n)
}

// ServeSOCKS5 accepts RFC 1928 SOCKS5 TCP CONNECT connections on ln using the same Policy.
func (p *EgressProxy) ServeSOCKS5(ctx context.Context, ln net.Listener) error {
	p.socksLn = ln
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go p.handleSOCKS5Conn(ctx, conn)
	}
}

func (p *EgressProxy) handleSOCKS5Conn(ctx context.Context, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(c)

	// 1) Greeting: VER, NMETHODS, METHODS...
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		return
	}
	nMethods, err := br.ReadByte()
	if err != nil {
		return
	}
	methods := make([]byte, int(nMethods))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Select NO AUTHENTICATION REQUIRED (0x00)
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2) Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	host, err := readSOCKSAddr(br, hdr[3])
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0}) // address type not supported
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	switch hdr[1] {
	case 0x01: // CONNECT (TCP): falls through to the dial + relay below.
	case 0x03: // UDP ASSOCIATE: the parsed host:port is the client's advertised
		// source, which we do not pin; the relay binds its own socket and
		// scope-checks each datagram's true destination (SOCKS5 is never chained
		// through the capture proxy, so UDP bypasses it too).
		p.handleUDPAssociate(ctx, c)
		return
	default: // refuse BIND (0x02) and anything else
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	pol, err := p.Policy.current(ctx)
	if err != nil {
		p.Policy.logDecision(host, port, "", p.proto("socks5"), "deny", 0)
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	up, addr, err := pol.DialPinned(ctx, host, port, p.proto("socks5"))
	if err != nil {
		_, _ = c.Write([]byte{0x05, socksReplyCode(err), 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()

	if pol.IsADBEndpoint(addr, port) {
		deadline := time.Now().Add(adbControlTimeout)
		_ = c.SetDeadline(deadline)
		_ = up.SetDeadline(deadline)
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		n, refused := relayADBFiltered(c, br, up, pol.ADBSerial)
		decision := "allow_adb"
		if refused {
			decision = "deny_adb"
		}
		pol.logDecision(host, port, addr.String(), p.proto("socks5"), decision, n)
		return
	}

	_ = c.SetDeadline(time.Time{})
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	n := relayBidirectional(c, br, up)
	pol.logDecision(host, port, addr.String(), p.proto("socks5"), "allow", n)
}

// readSOCKSAddr consumes a SOCKS5 address (ATYP + DST.ADDR, not the port) and
// returns it as a host string. IPv4/IPv6 come back as literals, domain names as
// text. An unsupported ATYP or short read is an error.
func readSOCKSAddr(br *bufio.Reader, atyp byte) (string, error) {
	switch atyp {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		ip, _ := netip.AddrFromSlice(buf)
		return ip.String(), nil
	case 0x03: // Domain name
		l, err := br.ReadByte()
		if err != nil {
			return "", err
		}
		buf := make([]byte, int(l))
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return "", err
		}
		ip, _ := netip.AddrFromSlice(buf)
		return ip.String(), nil
	default:
		return "", fmt.Errorf("unsupported SOCKS atyp %d", atyp)
	}
}

// handleUDPAssociate implements the SOCKS5 UDP ASSOCIATE command (RFC 1928). It
// binds a relay UDP socket on the interface the client reached us on (the
// per-task network), replies with that BND.ADDR:BND.PORT, then relays datagrams
// until the TCP control connection c closes. The policy snapshot is taken once
// per association; each datagram's destination is scope-checked through the
// same EgressPolicy as TCP, with the caps in types.go to bound amplification
// and fan-out. ADB endpoints are never exposed over UDP.
func (p *EgressProxy) handleUDPAssociate(ctx context.Context, c net.Conn) {
	pol, err := p.Policy.current(ctx)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	localTCP, ok := c.LocalAddr().(*net.TCPAddr)
	if !ok {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: localTCP.IP, Port: 0})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relay.Close()

	bnd, ok := relay.LocalAddr().(*net.UDPAddr)
	ip4 := bnd.IP.To4()
	if !ok || ip4 == nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	reply := []byte{0x05, 0x00, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(bnd.Port >> 8), byte(bnd.Port)}
	_ = c.SetDeadline(time.Time{})
	if _, err := c.Write(reply); err != nil {
		return
	}

	done := make(chan struct{})
	go p.runUDPRelay(ctx, pol, relay, done)

	// The association lives as long as the control connection. Any read return
	// (EOF or error) means the client is gone; tear the relay down then.
	buf := make([]byte, 256)
	for {
		if _, err := c.Read(buf); err != nil {
			break
		}
	}
	close(done)
}

type udpUpstream struct {
	conn *net.UDPConn
	host string
	port int
}

// runUDPRelay pumps datagrams between the single client source and
// per-destination upstream sockets until done is closed. It learns the client's
// source address from the first datagram and ignores datagrams from any other
// source.
func (p *EgressProxy) runUDPRelay(ctx context.Context, pol *EgressPolicy, relay *net.UDPConn, done <-chan struct{}) {
	var mu sync.Mutex
	upstreams := map[string]*udpUpstream{}
	closed := false
	defer func() {
		mu.Lock()
		closed = true
		for _, u := range upstreams {
			_ = u.conn.Close()
		}
		mu.Unlock()
	}()
	go func() {
		<-done
		_ = relay.Close()
	}()

	var clientAddr *net.UDPAddr
	buf := make([]byte, 64*1024)
	for {
		_ = relay.SetReadDeadline(time.Now().Add(UDPAssocIdleSeconds * time.Second))
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if clientAddr == nil {
			clientAddr = src
		} else if !udpAddrEqual(src, clientAddr) {
			continue // only the associated client may send
		}
		host, port, payload, ok := parseSOCKSUDP(buf[:n])
		if !ok || len(payload) > MaxUDPDatagramBytes {
			continue
		}
		key := net.JoinHostPort(host, strconv.Itoa(port))
		mu.Lock()
		u := upstreams[key]
		atCap := u == nil && len(upstreams) >= MaxUDPUpstreamsPerAssoc
		mu.Unlock()
		if atCap {
			continue
		}
		if u == nil {
			conn, addr, derr := pol.DialPinnedUDP(ctx, host, port, p.proto("socks5-udp"))
			if derr != nil {
				continue // DialPinnedUDP already logged the denial
			}
			u = &udpUpstream{conn: conn, host: host, port: port}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = conn.Close()
				return
			}
			upstreams[key] = u
			mu.Unlock()
			pol.logDecision(host, port, addr.String(), p.proto("socks5-udp"), "allow", 0)
			go p.pumpUDPReplies(relay, u, clientAddr)
		}
		_, _ = u.conn.Write(payload)
	}
}

// pumpUDPReplies reads datagrams from one upstream and wraps each in a SOCKS5
// UDP header addressed to the upstream's destination before sending it back to
// the client through the relay socket.
func (p *EgressProxy) pumpUDPReplies(relay *net.UDPConn, u *udpUpstream, clientAddr *net.UDPAddr) {
	buf := make([]byte, 64*1024)
	for {
		_ = u.conn.SetReadDeadline(time.Now().Add(UDPAssocIdleSeconds * time.Second))
		n, err := u.conn.Read(buf)
		if err != nil {
			return
		}
		if n > MaxUDPDatagramBytes {
			continue
		}
		out := encodeSOCKSUDP(u.host, u.port, buf[:n])
		if _, err := relay.WriteToUDP(out, clientAddr); err != nil {
			return
		}
	}
}

// parseSOCKSUDP parses an RFC 1928 UDP request header and returns the
// destination host/port and the payload. Fragmented datagrams (FRAG != 0) and
// malformed headers are rejected.
func parseSOCKSUDP(b []byte) (host string, port int, payload []byte, ok bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 || b[2] != 0 { // RSV(2)=0, FRAG=0
		return "", 0, nil, false
	}
	off := 4
	switch b[3] {
	case 0x01:
		if len(b) < off+4+2 {
			return "", 0, nil, false
		}
		ip, _ := netip.AddrFromSlice(b[off : off+4])
		host = ip.String()
		off += 4
	case 0x04:
		if len(b) < off+16+2 {
			return "", 0, nil, false
		}
		ip, _ := netip.AddrFromSlice(b[off : off+16])
		host = ip.String()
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

// encodeSOCKSUDP wraps payload in an RFC 1928 UDP reply header addressed to
// host:port (an IP literal uses ATYP 1/4; anything else is sent as a domain).
func encodeSOCKSUDP(host string, port int, payload []byte) []byte {
	hdr := []byte{0, 0, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			hdr = append(hdr, 0x01)
		} else {
			hdr = append(hdr, 0x04)
		}
		hdr = append(hdr, ip.AsSlice()...)
	} else {
		hdr = append(hdr, 0x03, byte(len(host)))
		hdr = append(hdr, host...)
	}
	hdr = append(hdr, byte(port>>8), byte(port))
	return append(hdr, payload...)
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	return a != nil && b != nil && a.Port == b.Port && a.IP.Equal(b.IP)
}

func relayBidirectional(client net.Conn, clientBuf io.Reader, upstream net.Conn) int64 {
	var wg sync.WaitGroup
	var c2u, u2c int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		c2u, _ = io.Copy(upstream, clientBuf)
		if tc, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		u2c, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
	return c2u + u2c
}

// ListenAndServe starts both the HTTP proxy and SOCKS5 proxy until ctx is cancelled.
func (p *EgressProxy) ListenAndServe(ctx context.Context, httpAddr, socksAddr string) error {
	hln, err := net.Listen("tcp", httpAddr)
	if err != nil {
		return fmt.Errorf("listen http proxy %s: %w", httpAddr, err)
	}
	p.httpLn = hln
	errCh := make(chan error, 2)
	go func() {
		if err := p.httpServer.Serve(hln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	if socksAddr != "" {
		sln, err := net.Listen("tcp", socksAddr)
		if err != nil {
			_ = p.Close()
			return fmt.Errorf("listen socks5 proxy %s: %w", socksAddr, err)
		}
		p.socksLn = sln
		go func() {
			if err := p.ServeSOCKS5(ctx, sln); err != nil {
				errCh <- err
			}
		}()
	}
	select {
	case <-ctx.Done():
		_ = p.Close()
		return nil
	case err := <-errCh:
		_ = p.Close()
		return err
	}
}

// Close shuts down both listeners.
func (p *EgressProxy) Close() error {
	if p.httpServer != nil {
		_ = p.httpServer.Close()
	}
	if p.socksLn != nil {
		_ = p.socksLn.Close()
	}
	return nil
}

// egressErrorStatus maps a Check or DialPinned error to the proxy's HTTP status:
// 403 only for a policy refusal; a scope host that does not resolve, or an
// upstream that cannot be reached, is a 502 so the client does not read it as
// a missing approval.
func egressErrorStatus(err error) int {
	if errors.Is(err, ErrEgressDNS) || errors.Is(err, ErrEgressUpstream) {
		return http.StatusBadGateway
	}
	return http.StatusForbidden
}

// socksReplyCode is egressErrorStatus for SOCKS5 (RFC 1928): 0x04 host
// unreachable for a name without addresses, 0x05 connection refused for an
// upstream failure, 0x02 not allowed by ruleset otherwise.
func socksReplyCode(err error) byte {
	switch {
	case errors.Is(err, ErrEgressDNS):
		return 0x04
	case errors.Is(err, ErrEgressUpstream):
		return 0x05
	}
	return 0x02
}
