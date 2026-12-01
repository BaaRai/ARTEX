package sandbox

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

type bufferedAuditConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedAuditConn) Read(p []byte) (int, error) { return c.reader.Read(p) }

type auditConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *auditConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

type auditListener struct {
	conn     *auditConn
	accepted bool
}

func (l *auditListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.conn.done
	return nil, net.ErrClosed
}
func (l *auditListener) Close() error   { return l.conn.Close() }
func (l *auditListener) Addr() net.Addr { return l.conn.LocalAddr() }

func sameAuthority(a, b string) bool {
	ah, ap, ae := splitHostPortDefault(a, 443)
	bh, bp, be := splitHostPortDefault(b, 443)
	return ae == nil && be == nil && ap == bp && strings.EqualFold(ah, bh)
}

func (p *EgressProxy) handleAuditConnect(w http.ResponseWriter, r *http.Request) {
	host, port, err := splitHostPortDefault(r.Host, 443)
	if err != nil || port < 1 || port > 65535 {
		http.Error(w, "invalid CONNECT target", 400)
		return
	}
	// CONNECT is only a tunnel request, not evidence of a URL visit. Every
	// decrypted request is checked again by DialPinned before an upstream dial.
	addr, err := p.Policy.ResolveAndCheck(r.Context(), host)
	if err != nil {
		p.Policy.logDecision(host, port, addr.String(), "https-connect", "deny", 0)
		http.Error(w, "CONNECT outside scope"+egressScopeHint, 403)
		return
	}
	cert, err := p.CA.certificate(host)
	if err != nil {
		http.Error(w, "audit certificate unavailable", 503)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "CONNECT unsupported", 500)
		return
	}
	raw, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer raw.Close()
	p.auditConnMu.Lock()
	if p.closed {
		p.auditConnMu.Unlock()
		return
	}
	p.auditConns[raw] = struct{}{}
	p.auditConnMu.Unlock()
	defer func() { p.auditConnMu.Lock(); delete(p.auditConns, raw); p.auditConnMu.Unlock() }()
	if _, err := io.WriteString(raw, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	secure := tls.Server(&bufferedAuditConn{Conn: raw, reader: buf.Reader}, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
	_ = secure.SetDeadline(time.Now().Add(15 * time.Second))
	if secure.HandshakeContext(r.Context()) != nil {
		p.Policy.logDecision(host, port, addr.String(), "https-connect", "error", 0)
		return
	}
	// Preserve connection metadata without inventing an HTTP response or URL.
	p.Policy.logDecision(host, port, addr.String(), "https-connect", "allow", 0)
	_ = secure.SetDeadline(time.Time{})
	conn := &auditConn{Conn: secure, done: make(chan struct{})}
	listener := &auditListener{conn: conn}
	defer listener.Close()
	srv := &http.Server{ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, inner *http.Request) {
		if inner.Method == http.MethodConnect || !sameAuthority(inner.Host, r.Host) || (inner.URL.Host != "" && !sameAuthority(inner.URL.Host, r.Host)) || (inner.URL.Scheme != "" && inner.URL.Scheme != "https") || inner.URL.User != nil {
			http.Error(w, "tunnel authority mismatch", 400)
			return
		}
		out := inner.Clone(inner.Context())
		out.URL.Scheme = "https"
		out.URL.Host = r.Host
		p.forwardAudited(w, out)
	})}
	_ = srv.Serve(listener)
}
