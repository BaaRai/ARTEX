package sandbox

import (
	"bufio"
	"context"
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
	Policy     *EgressPolicy
	httpServer *http.Server
	httpLn     net.Listener
	socksLn    net.Listener
}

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
	up, addr, err := p.Policy.DialPinned(r.Context(), host, port, "https-connect")
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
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
	p.Policy.logDecision(host, port, addr.String(), "https-connect", "allow", n)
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
	up, addr, err := p.Policy.DialPinned(r.Context(), host, port, "http")
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	defer up.Close()

	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")
	if p.Policy.Upstream != nil {
		// Past the CONNECT/SOCKS5 tunnel the far end is the TARGET ORIGIN:
		// the origin must receive the request line it would see from a
		// direct client — origin-form path and query (absolute-form belongs
		// to a client speaking TO a proxy, which the upstream was only
		// during the handshake). A plain Transport with a custom
		// DialContext writes origin-form, so URL.Opaque only needs to
		// override the request-line target with the path-absolute form;
		// RawQuery stays in place and RequestURI() appends it exactly once
		// (with Opaque carrying a pre-joined "?query" it would double).
		// The Host header
		// keeps the ORIGINAL name for virtual hosting: the pin governs the
		// tunnel, not HTTP semantics.
		outReq.URL.Opaque = originFormPath(r.URL)
	}

	tr := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return up, nil
		},
		DisableKeepAlives: true,
	}
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		p.Policy.logDecision(host, port, addr.String(), "http", "error", 0)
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
	p.Policy.logDecision(host, port, addr.String(), "http", "allow", n)
}

// originFormPath renders the path-absolute portion of the request target for
// the origin-form request line sent through a tunnel; RequestURI() appends
// the query to it exactly once. An empty path normalizes to "/" (RFC 9110
// §7.1: the empty request path is equivalent to "/").
func originFormPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	if p[0] != '/' {
		return "/" + p
	}
	return p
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
	if hdr[1] != 0x01 { // Only CONNECT (0x01); refuse BIND / UDP ASSOCIATE
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch hdr[3] {
	case 0x01: // IPv4
		buf := make([]byte, 4)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	case 0x03: // Domain name
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		buf := make([]byte, int(l))
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		host = string(buf)
	case 0x04: // IPv6
		buf := make([]byte, 16)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		ip, _ := netip.AddrFromSlice(buf)
		host = ip.String()
	default:
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(portBuf))

	up, addr, err := p.Policy.DialPinned(ctx, host, port, "socks5")
	if err != nil {
		// 0x02 = connection not allowed by ruleset
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()

	_ = c.SetDeadline(time.Time{})
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	n := relayBidirectional(c, br, up)
	p.Policy.logDecision(host, port, addr.String(), "socks5", "allow", n)
}

func relayBidirectional(client net.Conn, clientBuf io.Reader, upstream net.Conn) int64 {
	var wg sync.WaitGroup
	var c2u, u2c int64
	wg.Add(2)
	go func() {
		defer wg.Done()
		c2u, _ = io.Copy(upstream, clientBuf)
		if cw, ok := upstream.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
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
