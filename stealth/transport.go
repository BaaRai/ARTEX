package stealth

import (
	"bufio"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
)

// errNotH2 marks a TLS connection whose ALPN did not select h2; the transport
// retries it with the HTTP/1.1 ordered writer.
var errNotH2 = errors.New("stealth: server did not negotiate h2")

const (
	defaultDialTimeout  = 30 * time.Second
	defaultTLSHandshake = 10 * time.Second
	maxH1IdlePerKey     = 2
	maxH1DrainBytes     = 256 << 10
)

type proxyContextKey struct{}

// Transport is a browser-impersonating http.RoundTripper: uTLS ClientHello,
// HTTP/2 via ALPN, an ordered HTTP/1.1 writer with keep-alive pooling, HTTP(S)
// CONNECT and SOCKS5 proxy support, and coherent browser headers.
type Transport struct {
	cfg     Config
	counter atomic.Uint64

	h1Mu   sync.Mutex
	h1Pool map[string]*h1Pool

	h2Mu sync.Mutex
	h2   map[string]*http2.Transport

	h1OnlyMu sync.Mutex
	h1Only   map[string]bool
}

func newTransport(cfg Config) *Transport {
	if cfg.Rotate == "" {
		if cfg.FixedProfile != "" {
			cfg.Rotate = "fixed"
		} else {
			cfg.Rotate = rotateDefault
		}
	}
	return &Transport{
		cfg:    cfg,
		h1Pool: map[string]*h1Pool{},
		h2:     map[string]*http2.Transport{},
		h1Only: map[string]bool{},
	}
}

// Config returns the transport configuration.
func (t *Transport) Config() Config { return t.cfg }

// CloseIdleConnections closes pooled HTTP/1.1 and HTTP/2 idle connections.
func (t *Transport) CloseIdleConnections() {
	t.h1Mu.Lock()
	for _, p := range t.h1Pool {
		p.closeAll()
	}
	t.h1Mu.Unlock()
	t.h2Mu.Lock()
	for _, tr := range t.h2 {
		tr.CloseIdleConnections()
	}
	t.h2Mu.Unlock()
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("stealth: nil request or URL")
	}
	if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
		return nil, fmt.Errorf("stealth: unsupported scheme %q", req.URL.Scheme)
	}
	p := t.profileFor(req)

	if t.cfg.Jitter > 0 {
		select {
		case <-time.After(rand.N(t.cfg.Jitter)):
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}

	// Clone so the caller's request and headers are not modified.
	req = req.Clone(req.Context())
	req.Header = req.Header.Clone()
	switch t.cfg.HeaderMode {
	case HeaderProfile:
		ApplyHeaders(req.Header, p, req.Method)
	case HeaderUAOnly:
		ApplyUserAgent(req.Header, p)
	case HeaderNone:
	}

	var proxyURL *url.URL
	if t.cfg.Proxy != nil {
		pu, err := t.cfg.Proxy(req)
		if err != nil {
			return nil, err
		}
		if pu != nil {
			pu, err = normalizeProxyURL(pu)
			if err != nil {
				return nil, err
			}
			proxyURL = pu
		}
	}

	if req.URL.Scheme == "https" && t.cfg.HTTP2 && !t.hostH1Only(req.URL.Host) {
		resp, err := t.roundTripH2(req, p, proxyURL)
		if err == nil {
			return t.maybeDecompress(resp), nil
		}
		if errors.Is(err, errNotH2) {
			t.markH1Only(req.URL.Host)
		} else {
			return nil, err
		}
	}
	resp, err := t.roundTripH1(req, p, proxyURL)
	if err != nil {
		return nil, err
	}
	return t.maybeDecompress(resp), nil
}

func (t *Transport) hostH1Only(host string) bool {
	t.h1OnlyMu.Lock()
	defer t.h1OnlyMu.Unlock()
	return t.h1Only[strings.ToLower(host)]
}

func (t *Transport) markH1Only(host string) {
	t.h1OnlyMu.Lock()
	t.h1Only[strings.ToLower(host)] = true
	t.h1OnlyMu.Unlock()
}

// ---------- HTTP/2 over uTLS ----------

func (t *Transport) h2TransportFor(p Profile) *http2.Transport {
	t.h2Mu.Lock()
	defer t.h2Mu.Unlock()
	if tr := t.h2[p.Name]; tr != nil {
		return tr
	}
	tr := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
			var pu *url.URL
			if v, ok := ctx.Value(proxyContextKey{}).(*url.URL); ok {
				pu = v
			}
			raw, err := t.dialThroughProxy(ctx, pu, addr, p)
			if err != nil {
				return nil, err
			}
			conn, err := t.tlsHandshake(ctx, raw, hostnameFromAddr(addr), p, "h2")
			if err != nil {
				return nil, err
			}
			return conn, nil
		},
		DisableCompression: true,
		IdleConnTimeout:    t.cfg.IdleConnTimeout,
	}
	t.h2[p.Name] = tr
	return tr
}

func (t *Transport) roundTripH2(req *http.Request, p Profile, proxyURL *url.URL) (*http.Response, error) {
	// HTTP/2 forbids connection-specific headers; browsers omit Connection on h2.
	req.Header.Del("Connection")
	req.Header.Del("Keep-Alive")
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Transfer-Encoding")
	req.Header.Del("Upgrade")
	ctx := context.WithValue(req.Context(), proxyContextKey{}, proxyURL)
	resp, err := t.h2TransportFor(p).RoundTrip(req.WithContext(ctx))
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// ---------- HTTP/1.1 ordered writer with keep-alive pool ----------

type h1Conn struct {
	conn     net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	tlsState *tls.ConnectionState
	lastUsed time.Time
}

type h1Pool struct {
	mu   sync.Mutex
	idle map[string][]*h1Conn
}

func newH1Pool() *h1Pool { return &h1Pool{idle: map[string][]*h1Conn{}} }

func (p *h1Pool) take(key string, idleTimeout time.Duration) *h1Conn {
	p.mu.Lock()
	defer p.mu.Unlock()
	list := p.idle[key]
	for len(list) > 0 {
		c := list[len(list)-1]
		list = list[:len(list)-1]
		p.idle[key] = list
		if idleTimeout > 0 && !c.lastUsed.IsZero() && time.Since(c.lastUsed) > idleTimeout {
			_ = c.conn.Close()
			continue
		}
		return c
	}
	return nil
}

func (p *h1Pool) put(key string, c *h1Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.lastUsed = time.Now()
	list := p.idle[key]
	if len(list) >= maxH1IdlePerKey {
		old := list[0]
		list = list[1:]
		_ = old.conn.Close()
	}
	p.idle[key] = append(list, c)
}

func (p *h1Pool) closeAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, list := range p.idle {
		for _, c := range list {
			_ = c.conn.Close()
		}
	}
	p.idle = map[string][]*h1Conn{}
}

func (t *Transport) h1PoolFor(p Profile) *h1Pool {
	t.h1Mu.Lock()
	defer t.h1Mu.Unlock()
	pool := t.h1Pool[p.Name]
	if pool == nil {
		pool = newH1Pool()
		t.h1Pool[p.Name] = pool
	}
	return pool
}

func (t *Transport) roundTripH1(req *http.Request, p Profile, proxyURL *url.URL) (*http.Response, error) {
	targetAddr := canonicalAddr(req.URL)
	key := req.URL.Scheme + "|" + targetAddr + "|" + proxyKey(proxyURL)
	pool := t.h1PoolFor(p)

	for attempt := 0; attempt < 2; attempt++ {
		hc := pool.take(key, t.cfg.IdleConnTimeout)
		reused := hc != nil
		if hc == nil {
			var err error
			hc, err = t.dialH1(req.Context(), req, p, proxyURL)
			if err != nil {
				return nil, err
			}
		}
		stopCancel := context.AfterFunc(req.Context(), func() { _ = hc.conn.Close() })
		reqForAttempt := req
		if attempt > 0 && req.GetBody != nil {
			body, err := req.GetBody()
			if err != nil {
				stopCancel()
				_ = hc.conn.Close()
				return nil, err
			}
			reqForAttempt = req.Clone(req.Context())
			reqForAttempt.Body = body
		}
		_ = hc.conn.SetWriteDeadline(deadlineOrZero(req.Context(), 0))
		if err := t.writeH1Request(hc, reqForAttempt, p, proxyURL, targetAddr); err != nil {
			stopCancel()
			_ = hc.conn.Close()
			if ctxErr := req.Context().Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if reused && replayable(req) {
				if req.GetBody != nil {
					if body, berr := req.GetBody(); berr == nil {
						req = req.Clone(req.Context())
						req.Body = body
					}
				}
				continue
			}
			return nil, err
		}
		_ = hc.conn.SetWriteDeadline(time.Time{})
		readTimeout := t.cfg.ResponseHeaderTimeout
		if d, ok := req.Context().Deadline(); ok {
			until := time.Until(d)
			if until < 0 {
				until = 0
			}
			if readTimeout == 0 || until < readTimeout {
				readTimeout = until
			}
		}
		if readTimeout > 0 {
			_ = hc.conn.SetReadDeadline(time.Now().Add(readTimeout))
		}
		resp, err := http.ReadResponse(hc.br, reqForAttempt)
		if err != nil {
			stopCancel()
			_ = hc.conn.Close()
			if ctxErr := req.Context().Err(); ctxErr != nil {
				return nil, ctxErr
			}
			if reused && replayable(req) {
				if req.GetBody != nil {
					if body, berr := req.GetBody(); berr == nil {
						req = req.Clone(req.Context())
						req.Body = body
					}
				}
				continue
			}
			return nil, err
		}
		_ = hc.conn.SetReadDeadline(time.Time{})
		resp.Request = reqForAttempt
		resp.TLS = hc.tlsState

		keepAlive := !t.cfg.DisableKeepAlives && !reqForAttempt.Close && !resp.Close &&
			!headerContainsToken(reqForAttempt.Header.Get("Connection"), "close") &&
			!headerContainsToken(resp.Header.Get("Connection"), "close")
		resp.Body = &h1Body{
			body:      resp.Body,
			hc:        hc,
			pool:      pool,
			key:       key,
			keepAlive: keepAlive,
			stop:      stopCancel,
		}
		return resp, nil
	}
	return nil, errors.New("stealth: HTTP/1.1 request failed after retry")
}

func replayable(req *http.Request) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	return req.GetBody != nil
}

type h1Body struct {
	body      io.ReadCloser
	hc        *h1Conn
	pool      *h1Pool
	key       string
	keepAlive bool
	stop      func() bool
	once      sync.Once
}

func (b *h1Body) Read(p []byte) (int, error) { return b.body.Read(p) }

func (b *h1Body) Close() error {
	var err error
	b.once.Do(func() {
		clean := false
		if b.keepAlive {
			clean = drainBody(b.body, maxH1DrainBytes)
		}
		if cerr := b.body.Close(); err == nil && cerr != nil && !errors.Is(cerr, http.ErrBodyReadAfterClose) {
			// ReadResponse bodies normally close cleanly; a close error means
			// the connection is not reusable.
			clean = false
		}
		if b.stop != nil && !b.stop() {
			clean = false
		}
		if clean && b.keepAlive {
			_ = b.hc.conn.SetDeadline(time.Time{})
			b.pool.put(b.key, b.hc)
			return
		}
		_ = b.hc.conn.Close()
	})
	return err
}

func drainBody(body io.Reader, limit int64) bool {
	if body == nil {
		return true
	}
	buf := make([]byte, 4096)
	var total int64
	for {
		n, err := body.Read(buf)
		total += int64(n)
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if total >= limit {
			return false
		}
	}
}

func (t *Transport) writeH1Request(hc *h1Conn, req *http.Request, p Profile, proxyURL *url.URL, targetAddr string) error {
	w := hc.bw
	uri := req.URL.RequestURI()
	if uri == "" {
		uri = "/"
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if h, err := httpguts.PunycodeHostPort(host); err == nil {
		host = h
	}
	if req.URL.Scheme == "http" && proxyURL != nil && isHTTPProxy(proxyURL) {
		uri = req.URL.Scheme + "://" + host + uri
	}
	if _, err := fmt.Fprintf(w, "%s %s HTTP/1.1\r\n", req.Method, uri); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w, "Host: %s\r\n", host); err != nil {
		return err
	}

	hdr := req.Header.Clone()
	if req.URL.Scheme == "http" && proxyURL != nil && isHTTPProxy(proxyURL) && proxyURL.User != nil && !headerPresent(hdr, "Proxy-Authorization") {
		hdr.Set("Proxy-Authorization", "Basic "+basicAuth(proxyURL.User))
	}
	if t.cfg.DisableKeepAlives {
		hdr.Set("Connection", "close")
	}

	written := map[string]bool{
		"Host":              true,
		"Content-Length":    true,
		"Transfer-Encoding": true,
	}
	for _, f := range headersForMethod(p, req.Method) {
		canon := textproto.CanonicalMIMEHeaderKey(f.Name)
		if written[canon] {
			continue
		}
		vals, ok := lookupHeader(hdr, canon)
		if !ok {
			continue
		}
		written[canon] = true
		if err := writeHeaderLine(w, f.Name, vals); err != nil {
			return err
		}
	}
	keys := make([]string, 0, len(hdr))
	for k := range hdr {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if written[canon] {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if written[canon] {
			continue
		}
		written[canon] = true
		if err := writeHeaderLine(w, canon, hdr[k]); err != nil {
			return err
		}
	}

	hasBody := req.Body != nil && req.Body != http.NoBody
	if hasBody {
		if req.ContentLength >= 0 {
			if _, err := fmt.Fprintf(w, "Content-Length: %d\r\n", req.ContentLength); err != nil {
				return err
			}
		} else {
			if _, err := fmt.Fprint(w, "Transfer-Encoding: chunked\r\n"); err != nil {
				return err
			}
		}
	} else if req.ContentLength > 0 {
		if _, err := fmt.Fprintf(w, "Content-Length: %d\r\n", req.ContentLength); err != nil {
			return err
		}
	} else if methodUsuallyHasBody(req.Method) {
		if _, err := fmt.Fprint(w, "Content-Length: 0\r\n"); err != nil {
			return err
		}
	}
	if _, err := fmt.Fprint(w, "\r\n"); err != nil {
		return err
	}
	if hasBody {
		if req.ContentLength >= 0 {
			if _, err := io.Copy(w, req.Body); err != nil {
				return err
			}
		} else {
			buf := make([]byte, 32*1024)
			for {
				n, err := req.Body.Read(buf)
				if n > 0 {
					if _, werr := fmt.Fprintf(w, "%x\r\n", n); werr != nil {
						return werr
					}
					if _, werr := w.Write(buf[:n]); werr != nil {
						return werr
					}
					if _, werr := fmt.Fprint(w, "\r\n"); werr != nil {
						return werr
					}
				}
				if err == io.EOF {
					break
				}
				if err != nil {
					return err
				}
			}
			if _, err := fmt.Fprint(w, "0\r\n\r\n"); err != nil {
				return err
			}
		}
	}
	return w.Flush()
}

func writeHeaderLine(w *bufio.Writer, name string, vals []string) error {
	if len(vals) == 0 {
		return nil
	}
	if strings.EqualFold(name, "Cookie") {
		if _, err := fmt.Fprintf(w, "%s: %s\r\n", name, strings.Join(vals, "; ")); err != nil {
			return err
		}
		return nil
	}
	for _, v := range vals {
		if _, err := fmt.Fprintf(w, "%s: %s\r\n", name, v); err != nil {
			return err
		}
	}
	return nil
}

func lookupHeader(h http.Header, canonical string) ([]string, bool) {
	if vals, ok := h[canonical]; ok {
		return vals, true
	}
	for k, vals := range h {
		if strings.EqualFold(k, canonical) {
			return vals, true
		}
	}
	return nil, false
}

func methodUsuallyHasBody(method string) bool {
	switch strings.ToUpper(method) {
	case http.MethodPost, http.MethodPut, http.MethodPatch:
		return true
	}
	return false
}

func headerContainsToken(v, token string) bool {
	for part := range strings.SplitSeq(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

func deadlineOrZero(ctx context.Context, _ time.Duration) time.Time {
	if d, ok := ctx.Deadline(); ok {
		return d
	}
	return time.Time{}
}

// ---------- dialing, proxy CONNECT, SOCKS5, TLS ----------

func (t *Transport) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	dial := t.cfg.DialContext
	if dial == nil {
		d := &net.Dialer{Timeout: defaultDialTimeout, KeepAlive: 30 * time.Second}
		dial = d.DialContext
	}
	return dial(ctx, network, addr)
}

func (t *Transport) dialH1(ctx context.Context, req *http.Request, p Profile, proxyURL *url.URL) (*h1Conn, error) {
	targetAddr := canonicalAddr(req.URL)
	var raw net.Conn
	var err error
	if req.URL.Scheme == "https" {
		raw, err = t.dialThroughProxy(ctx, proxyURL, targetAddr, p)
		if err == nil {
			raw, err = t.tlsHandshake(ctx, raw, req.URL.Hostname(), p, "http/1.1")
		}
	} else {
		switch {
		case proxyURL == nil:
			raw, err = t.dial(ctx, "tcp", targetAddr)
		case isHTTPProxy(proxyURL):
			raw, err = t.dial(ctx, "tcp", canonicalProxyAddr(proxyURL))
			if err == nil && proxyURL.Scheme == "https" {
				raw, err = t.tlsToProxy(ctx, raw, proxyURL)
			}
		default:
			raw, err = t.socks5Connect(ctx, proxyURL, targetAddr)
		}
	}
	if err != nil {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, err
	}
	return &h1Conn{
		conn:     raw,
		br:       bufio.NewReader(raw),
		bw:       bufio.NewWriter(raw),
		tlsState: stdTLSState(raw),
	}, nil
}

// dialThroughProxy returns a raw TCP connection to targetAddr: direct, through
// SOCKS5, or through an HTTP(S) proxy CONNECT tunnel.
func (t *Transport) dialThroughProxy(ctx context.Context, proxyURL *url.URL, targetAddr string, p Profile) (net.Conn, error) {
	if proxyURL == nil {
		return t.dial(ctx, "tcp", targetAddr)
	}
	switch strings.ToLower(proxyURL.Scheme) {
	case "socks5", "socks5h":
		return t.socks5Connect(ctx, proxyURL, targetAddr)
	case "http", "https":
		return t.connectTunnel(ctx, proxyURL, targetAddr, p)
	default:
		return nil, fmt.Errorf("stealth: unsupported proxy scheme %q", proxyURL.Scheme)
	}
}

func (t *Transport) connectTunnel(ctx context.Context, proxyURL *url.URL, targetAddr string, p Profile) (net.Conn, error) {
	raw, err := t.dial(ctx, "tcp", canonicalProxyAddr(proxyURL))
	if err != nil {
		return nil, err
	}
	if proxyURL.Scheme == "https" {
		raw, err = t.tlsToProxy(ctx, raw, proxyURL)
		if err != nil {
			return nil, err
		}
	}
	if d, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(d)
	} else {
		_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\nProxy-Connection: keep-alive\r\n", targetAddr, targetAddr, p.UserAgent)
	if proxyURL.User != nil {
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", basicAuth(proxyURL.User))
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(raw, b.String()); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("stealth: proxy CONNECT write: %w", err)
	}
	br := bufio.NewReader(raw)
	line, err := br.ReadString('\n')
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("stealth: proxy CONNECT read: %w", err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		_ = raw.Close()
		return nil, fmt.Errorf("stealth: proxy CONNECT malformed response %q", strings.TrimSpace(line))
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 200 || code >= 300 {
		_ = raw.Close()
		return nil, fmt.Errorf("stealth: proxy CONNECT answered %s", strings.TrimSpace(line))
	}
	for {
		h, err := br.ReadString('\n')
		if err != nil {
			_ = raw.Close()
			return nil, fmt.Errorf("stealth: proxy CONNECT headers: %w", err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	_ = raw.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: raw, r: br}, nil
	}
	return raw, nil
}

func (t *Transport) tlsToProxy(ctx context.Context, raw net.Conn, proxyURL *url.URL) (net.Conn, error) {
	cfg := &tls.Config{ServerName: proxyURL.Hostname(), InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}
	tc := tls.Client(raw, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("stealth: proxy TLS handshake: %w", err)
	}
	return tc, nil
}

func (t *Transport) socks5Connect(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	raw, err := t.dial(ctx, "tcp", canonicalProxyAddr(proxyURL))
	if err != nil {
		return nil, err
	}
	if d, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(d)
	} else {
		_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	}
	fail := func(err error) (net.Conn, error) {
		_ = raw.Close()
		return nil, fmt.Errorf("stealth: socks5: %w", err)
	}
	methods := []byte{0x00}
	if proxyURL.User != nil {
		methods = []byte{0x00, 0x02}
	}
	if _, err := raw.Write(append([]byte{0x05, byte(len(methods))}, methods...)); err != nil {
		return fail(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(raw, reply[:]); err != nil {
		return fail(err)
	}
	if reply[0] != 0x05 {
		return fail(fmt.Errorf("bad version %d", reply[0]))
	}
	if reply[1] == 0x02 {
		if proxyURL.User == nil {
			return fail(errors.New("proxy requested authentication"))
		}
		pass, _ := proxyURL.User.Password()
		user := proxyURL.User.Username()
		if len(user) > 255 || len(pass) > 255 {
			return fail(errors.New("credentials too long"))
		}
		auth := append([]byte{0x01, byte(len(user))}, []byte(user)...)
		auth = append(auth, byte(len(pass)))
		auth = append(auth, []byte(pass)...)
		if _, err := raw.Write(auth); err != nil {
			return fail(err)
		}
		var ar [2]byte
		if _, err := io.ReadFull(raw, ar[:]); err != nil {
			return fail(err)
		}
		if ar[1] != 0x00 {
			return fail(errors.New("authentication failed"))
		}
	} else if reply[1] != 0x00 {
		return fail(fmt.Errorf("no acceptable auth method (%d)", reply[1]))
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return fail(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return fail(fmt.Errorf("bad port %q", portStr))
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fail(errors.New("hostname too long"))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := raw.Write(req); err != nil {
		return fail(err)
	}
	var head [4]byte
	if _, err := io.ReadFull(raw, head[:]); err != nil {
		return fail(err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		return fail(fmt.Errorf("connect rejected (%d)", head[1]))
	}
	var addrLen int
	switch head[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(raw, l[:]); err != nil {
			return fail(err)
		}
		addrLen = int(l[0])
	default:
		return fail(fmt.Errorf("bad address type %d", head[3]))
	}
	if _, err := io.CopyN(io.Discard, raw, int64(addrLen+2)); err != nil {
		return fail(err)
	}
	_ = raw.SetDeadline(time.Time{})
	return raw, nil
}

func (t *Transport) tlsHandshake(ctx context.Context, raw net.Conn, serverName string, p Profile, alpn string) (net.Conn, error) {
	hctx, cancel := withTimeout(ctx, t.cfg.TLSHandshakeTimeout)
	defer cancel()

	tlsCfg := t.cfg.TLSClientConfig
	if !t.cfg.TLS {
		cfg := &tls.Config{ServerName: serverName, NextProtos: []string{alpn}}
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
			if cfg.ServerName == "" {
				cfg.ServerName = serverName
			}
			cfg.NextProtos = []string{alpn}
		}
		c := tls.Client(raw, cfg)
		if err := c.HandshakeContext(hctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		if alpn == "h2" && c.ConnectionState().NegotiatedProtocol != "h2" {
			_ = c.Close()
			return nil, errNotH2
		}
		return c, nil
	}

	cfg := &utls.Config{ServerName: serverName, NextProtos: []string{alpn}}
	if tlsCfg != nil {
		if tlsCfg.ServerName != "" {
			cfg.ServerName = tlsCfg.ServerName
		}
		cfg.InsecureSkipVerify = tlsCfg.InsecureSkipVerify
		cfg.RootCAs = tlsCfg.RootCAs
		cfg.MinVersion = tlsCfg.MinVersion
		cfg.MaxVersion = tlsCfg.MaxVersion
		cfg.Time = tlsCfg.Time
	}
	uconn := utls.UClient(raw, cfg, p.TLSClientHello)
	if err := uconn.BuildHandshakeState(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if alpn == "http/1.1" {
		for _, ext := range uconn.Extensions {
			if a, ok := ext.(*utls.ALPNExtension); ok {
				a.AlpnProtocols = []string{"http/1.1"}
			}
		}
		if err := uconn.BuildHandshakeState(); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	if err := uconn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if alpn == "h2" && uconn.ConnectionState().NegotiatedProtocol != "h2" {
		_ = uconn.Close()
		return nil, errNotH2
	}
	return uconn, nil
}

func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		return ctx, func() {}
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= d {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, d)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// ---------- response decompression ----------

func (t *Transport) maybeDecompress(resp *http.Response) *http.Response {
	if !t.cfg.Decompress || resp == nil || resp.Body == nil || resp.Body == http.NoBody {
		return resp
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc == "" || enc == "identity" {
		return resp
	}
	var (
		reader io.Reader
		closer io.Closer
		err    error
	)
	switch enc {
	case "gzip", "x-gzip":
		var gz *gzip.Reader
		gz, err = gzip.NewReader(resp.Body)
		if err == nil {
			reader, closer = gz, gz
		}
	case "deflate":
		var zr io.ReadCloser
		zr, err = zlib.NewReader(resp.Body)
		if err == nil {
			reader, closer = zr, zr
		}
	case "br":
		reader = brotli.NewReader(resp.Body)
	case "zstd":
		var zr *zstd.Decoder
		zr, err = zstd.NewReader(resp.Body)
		if err == nil {
			reader, closer = zr, zr.IOReadCloser()
		}
	default:
		return resp
	}
	if err != nil {
		return resp
	}
	resp.Body = &decodedBody{Reader: reader, decoder: closer, raw: resp.Body}
	resp.Uncompressed = true
	resp.Header.Del("Content-Encoding")
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	return resp
}

type decodedBody struct {
	io.Reader
	decoder io.Closer
	raw     io.ReadCloser
}

func (b *decodedBody) Close() error {
	if b.decoder != nil {
		_ = b.decoder.Close()
	}
	return b.raw.Close()
}

// ---------- helpers ----------

func normalizeProxyURL(pu *url.URL) (*url.URL, error) {
	if pu == nil {
		return nil, nil
	}
	u := *pu
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme == "" {
		u.Scheme = "http"
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("stealth: unsupported proxy scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("stealth: proxy URL has no host")
	}
	if u.Port() == "" {
		port := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[u.Scheme]
		u.Host = net.JoinHostPort(u.Hostname(), port)
	}
	return &u, nil
}

func isHTTPProxy(u *url.URL) bool {
	if u == nil {
		return false
	}
	s := strings.ToLower(u.Scheme)
	return s == "http" || s == "https"
}

func canonicalAddr(u *url.URL) string {
	if u == nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	host := u.Hostname()
	if h, err := httpguts.PunycodeHostPort(host); err == nil {
		host = h
	}
	return net.JoinHostPort(host, port)
}

func canonicalProxyAddr(u *url.URL) string {
	if u.Port() != "" {
		return net.JoinHostPort(u.Hostname(), u.Port())
	}
	port := map[string]string{"http": "80", "https": "443", "socks5": "1080", "socks5h": "1080"}[strings.ToLower(u.Scheme)]
	return net.JoinHostPort(u.Hostname(), port)
}

func proxyKey(u *url.URL) string {
	if u == nil {
		return ""
	}
	// Do not include credentials in a map key.
	clean := *u
	clean.User = nil
	return clean.String()
}

func hostnameFromAddr(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func basicAuth(u *url.Userinfo) string {
	if u == nil {
		return ""
	}
	pass, _ := u.Password()
	return base64.StdEncoding.EncodeToString([]byte(u.Username() + ":" + pass))
}

func stdTLSState(c net.Conn) *tls.ConnectionState {
	switch tc := c.(type) {
	case *tls.Conn:
		st := tc.ConnectionState()
		return &st
	case *utls.UConn:
		s := tc.ConnectionState()
		return &tls.ConnectionState{
			Version:                     s.Version,
			HandshakeComplete:           s.HandshakeComplete,
			DidResume:                   s.DidResume,
			CipherSuite:                 s.CipherSuite,
			NegotiatedProtocol:          s.NegotiatedProtocol,
			NegotiatedProtocolIsMutual:  s.NegotiatedProtocolIsMutual,
			ServerName:                  s.ServerName,
			PeerCertificates:            s.PeerCertificates,
			VerifiedChains:              s.VerifiedChains,
			SignedCertificateTimestamps: s.SignedCertificateTimestamps,
			OCSPResponse:                s.OCSPResponse,
			TLSUnique:                   s.TLSUnique,
		}
	}
	return nil
}
