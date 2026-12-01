package sandbox

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/accessaudit"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// EgressProxy serves both an HTTP/HTTPS CONNECT proxy and a SOCKS5 TCP proxy
// backed by the same EgressPolicy (allowlist + DNS pinning + JSONL audit log).
type EgressProxy struct {
	Policy     *EgressPolicy
	CA         *AuditCA
	ProxyToken string
	Audit      func(accessaudit.Event)
	// UpstreamTLS is operator-owned; worker headers never control verification.
	UpstreamTLS *tls.Config
	httpServer  *http.Server
	httpLn      net.Listener
	socksLn     net.Listener
	auditConnMu sync.Mutex
	auditConns  map[net.Conn]struct{}
	closed      bool
}

// NewEgressProxy creates an EgressProxy bound to Policy.
func NewEgressProxy(policy *EgressPolicy) *EgressProxy {
	ep := &EgressProxy{Policy: policy, auditConns: map[net.Conn]struct{}{}}
	ep.httpServer = &http.Server{
		Handler:           ep,
		ReadHeaderTimeout: 15 * time.Second,
	}
	return ep
}

// ServeHTTP handles both HTTP CONNECT tunnels and plain HTTP proxy requests.
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.authorizedProxy(r.Header.Get("Proxy-Authorization")) {
		w.Header().Set("Proxy-Authenticate", `Basic realm="artex-task"`)
		http.Error(w, "task proxy authentication required", http.StatusProxyAuthRequired)
		return
	}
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
	if p.CA != nil {
		p.handleAuditConnect(w, r)
		return
	}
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
	if r.URL == nil || r.URL.Host == "" || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.User != nil {
		http.Error(w, "absolute HTTP(S) URL required", http.StatusBadRequest)
		return
	}
	p.forwardAudited(w, r)
}

func (p *EgressProxy) forwardAudited(w http.ResponseWriter, r *http.Request) {
	id := rand.Text()
	observe := func(outcome string, status int) {
		if p.Audit != nil {
			p.Audit(accessaudit.Event{URL: r.URL.String(), Method: r.Method, RequestID: id, Outcome: outcome, Status: status})
		}
	}
	observe("proxy_request", 0)
	portDefault := 80
	if r.URL.Scheme == "https" {
		portDefault = 443
	}
	host, port, err := splitHostPortDefault(r.URL.Host, portDefault)
	if err != nil {
		observe("policy_denied", 0)
		http.Error(w, "invalid target", 400)
		return
	}
	up, addr, err := p.Policy.DialPinned(r.Context(), host, port, r.URL.Scheme)
	if err != nil {
		observe("transport_error", 0)
		http.Error(w, "target unavailable or outside scope"+egressScopeHint, 403)
		return
	}
	defer up.Close()
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.Host = out.URL.Host
	out.Header.Del("Proxy-Authorization")
	out.Header.Del("Proxy-Connection")
	// Preserve Upgrade while removing headers nominated by Connection. Never let
	// a client smuggle proxy credentials or alternate host metadata upstream.
	stripHopHeaders(out.Header)
	tr := &http.Transport{Proxy: nil, DialContext: func(context.Context, string, string) (net.Conn, error) { return up, nil }, DisableKeepAlives: true, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: 60 * time.Second, TLSClientConfig: p.UpstreamTLS}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(out)
	if err != nil {
		observe("transport_error", 0)
		p.Policy.logDecision(host, port, addr.String(), r.URL.Scheme, "error", 0)
		http.Error(w, "upstream request failed", 502)
		return
	}
	defer resp.Body.Close()
	observe("response_headers", resp.StatusCode)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		p.relayUpgrade(w, r, resp)
		return
	}
	stripHopHeaders(resp.Header)
	for k, values := range resp.Header {
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	n, _ := io.Copy(w, resp.Body)
	p.Policy.logDecision(host, port, addr.String(), r.URL.Scheme, "allow", n)
}

func stripHopHeaders(h http.Header) {
	upgrade := h.Get("Upgrade")
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(name)
	}
	if upgrade != "" {
		h.Set("Connection", "Upgrade")
		h.Set("Upgrade", upgrade)
	}
}

func (p *EgressProxy) relayUpgrade(w http.ResponseWriter, r *http.Request, resp *http.Response) {
	upstream, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		http.Error(w, "invalid upgrade", 502)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "upgrade unsupported", 500)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	stripHopHeaders(resp.Header)
	// A 101 body is the live stream; writing the Response would consume it.
	fmt.Fprintf(buf, "HTTP/1.1 %s\r\n", resp.Status)
	_ = resp.Header.Write(buf)
	_, _ = buf.WriteString("\r\n")
	if buf.Flush() != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, buf); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, upstream); done <- struct{}{} }()
	<-done
	_ = upstream.Close()
	_ = client.Close()
	<-done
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
	// Each production task requires RFC 1929 credentials on SOCKS too, so
	// broad CIDR scopes cannot pivot through another task's proxy.
	selected := byte(0)
	if p.ProxyToken != "" {
		selected = 2
	}
	offered := false
	for _, method := range methods {
		if method == selected {
			offered = true
		}
	}
	if !offered {
		_, _ = c.Write([]byte{5, 255})
		return
	}
	if _, err := c.Write([]byte{5, selected}); err != nil {
		return
	}
	if selected == 2 {
		version, err := br.ReadByte()
		if err != nil || version != 1 {
			return
		}
		ul, err := br.ReadByte()
		if err != nil {
			return
		}
		username := make([]byte, int(ul))
		if _, err := io.ReadFull(br, username); err != nil {
			return
		}
		pl, err := br.ReadByte()
		if err != nil {
			return
		}
		password := make([]byte, int(pl))
		if _, err := io.ReadFull(br, password); err != nil {
			return
		}
		if string(username) != "artex" || subtle.ConstantTimeCompare(password, []byte(p.ProxyToken)) != 1 {
			_, _ = c.Write([]byte{1, 1})
			return
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			return
		}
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
		if tc, ok := upstream.(*net.TCPConn); ok {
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
	p.auditConnMu.Lock()
	p.closed = true
	for c := range p.auditConns {
		_ = c.Close()
	}
	p.auditConnMu.Unlock()
	if p.httpServer != nil {
		_ = p.httpServer.Close()
	}
	if p.socksLn != nil {
		_ = p.socksLn.Close()
	}
	return nil
}
