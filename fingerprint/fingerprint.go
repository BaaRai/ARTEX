// Package fingerprint builds HTTP transports whose TLS handshake is shaped by
// uTLS, so ARTEX does not present the Go standard library's TLS fingerprint.
//
// The standard library offers a fixed ClientHello: a known extension order, a
// fixed curve and cipher list and a fixed ALPN set. Any of those lets a server
// tell ARTEX apart from a browser. uTLS rebuilds the ClientHello to match a real
// browser (Chrome, Firefox, Safari, Edge, iOS) or randomises it. This package
// rotates across those profiles, one per connection.
//
// The handshake is injected through http.Transport.DialTLSContext, which the
// standard library calls instead of DialContext whenever no proxy is set on the
// transport. A proxy is therefore dialled here, in Dial, rather than through
// Transport.Proxy: SOCKS5 through golang.org/x/net/proxy and HTTP(S) through a
// manual CONNECT. That keeps a single code path for direct, SOCKS5 and HTTP
// proxy egress.
//
// The profile also decides the HTTP-level signals: the round tripper writes the
// User-Agent and, for the Chromium families, the Sec-CH-UA client hints.
package fingerprint

import (
	"bufio"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/proxy"
	"golang.org/x/net/publicsuffix"
)

// Logf records the egress decisions a connection takes: which browser profile
// shaped the ClientHello and whether the connection went direct or through a
// proxy. It is a variable so a caller can silence it or a test can capture it;
// the default writes to the standard logger.
var Logf = log.Printf

// handshakeTimeout bounds one TLS handshake done inside DialTLSContext. The
// http.Transport TLSHandshakeTimeout does not wrap a custom DialTLSContext, so
// the deadline is set on the connection here.
const handshakeTimeout = 30 * time.Second

// browser pairs a uTLS ClientHello shape with the User-Agent a real browser of
// that family sends. Rotating them together keeps the HTTP header consistent
// with the TLS fingerprint: a Chrome ClientHello is answered with a Chrome
// User-Agent, and so on. HelloRandomized was dropped because its randomized
// ClientHello sometimes lands on a curve utls cannot build a key share for,
// failing the handshake intermittently.
type browser struct {
	// name labels the family in the log line Logf writes; it has no effect on
	// the handshake itself.
	name string
	id   utls.ClientHelloID
	ua   string
	// ae is the Accept-Encoding token list the family sends. Chrome added zstd
	// in M123 (feature kZstdContentEncoding flipped to enabled by default in
	// February 2024, net/base/features.cc), so the Chrome 131 profile sends
	// "gzip, deflate, br, zstd"; Edge 85 (Chromium 85, pre-zstd) and the
	// Firefox 120 / Safari 16 / iOS 14 profiles do not.
	ae string
	// chUa holds the Sec-CH-UA brand list. Empty means the family sends no
	// Client Hints: Safari answers Accept-CH with per-hint values instead of
	// the brand list, and Firefox's support is partial.
	chUa string
	// platform and mobile fill Sec-CH-UA-Platform and Sec-CH-UA-Mobile; they
	// are only sent when chUa is set.
	platform string
	mobile   string
}

// browsers is the pool rotated across connections.
var browsers = []browser{
	// chrome: HelloChrome_131 is pinned (not _Auto) so the ClientHello major
	// matches the UA Chrome/131 and the sec-ch-ua v="131" brands exactly.
	{"chrome", utls.HelloChrome_131, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36", "gzip, deflate, br, zstd",
		`"Google Chrome";v="131", "Chromium";v="131", "Not?A_Brand";v="24"`, `"Windows"`, "?0"},
	// firefox: uTLS's newest Firefox ClientHello is 120 (HelloFirefox_Auto), so
	// the UA is pinned to Firefox 120 — a 133 UA over a 120 ClientHello is an
	// obvious inconsistency a checker can spot.
	{"firefox", utls.HelloFirefox_120, "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0", "gzip, deflate, br", "", "", ""},
	// safari: uTLS only ships one Safari ClientHello (16.0, which is also
	// HelloSafari_Auto), so the UA is pinned to Version/16.0. The macOS UA
	// platform token and the 605.1.15 WebKit build are the stable values Safari
	// has carried for years.
	{"safari", utls.HelloSafari_16_0, "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.0 Safari/605.1.15", "gzip, deflate, br", "", "", ""},
	// edge: uTLS ships only two Edge ClientHellos — 85 (HelloEdge_Auto) and 106,
	// the latter flagged in uTLS as "seems to be incompatible". 85 is the safe
	// pick, so the UA and the sec-ch-ua brands are pinned to 85 to match.
	{"edge", utls.HelloEdge_85, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/85.0.0.0 Safari/537.36 Edg/85.0.0.0", "gzip, deflate, br",
		`"Microsoft Edge";v="85", "Chromium";v="85", "Not?A_Brand";v="24"`, `"Windows"`, "?0"},
	// ios-safari: uTLS's iOS ClientHello is pinned to 14 (HelloIOS_Auto), so the
	// UA is pinned to iOS 14.0 — an 18_2 UA over an iOS 14 ClientHello is an
	// obvious inconsistency a checker can spot.
	{"ios-safari", utls.HelloIOS_14, "Mozilla/5.0 (iPhone; CPU iPhone OS 14_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/14.0 Mobile/15E148 Safari/604.1", "gzip, deflate, br", "", "", ""},
}

var (
	rotateMu  sync.Mutex
	rotateIdx int
)

// nextBrowser returns the next browser profile, rotating round-robin so every
// profile is used evenly across connections.
func nextBrowser() browser {
	rotateMu.Lock()
	defer rotateMu.Unlock()
	b := browsers[rotateIdx%len(browsers)]
	rotateIdx++
	return b
}

// browserCtxKey carries the browser chosen at RoundTrip time down to the TLS
// handshake, so the User-Agent header and the ClientHello come from one profile
// for a single request.
type browserCtxKey struct{}

// DialFunc opens the raw connection a TLS handshake will run over. It matches
// the signature http.Transport expects of DialContext.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ctxDialer is what the concrete SOCKS5 dialler satisfies. proxy.SOCKS5 returns
// it typed as proxy.Dialer, whose interface has no DialContext.
type ctxDialer interface {
	DialContext(ctx context.Context, network, addr string) (net.Conn, error)
}

// Direct returns a DialFunc that connects straight to the target.
func Direct() DialFunc {
	d := baseDialer()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		Logf("[fingerprint] dial direct to %s", addr)
		return d.DialContext(ctx, network, addr)
	}
}

// Proxy returns a DialFunc that reaches the target through proxyRaw. The scheme
// selects the mechanism: socks5 / socks5h use a SOCKS5 dialler, http / https use
// a CONNECT tunnel. An empty proxyRaw means a direct connection.
func Proxy(proxyRaw string) DialFunc {
	if proxyRaw == "" {
		return Direct()
	}
	u, err := url.Parse(proxyRaw)
	if err != nil {
		// Surfaced at dial time so a bad proxy fails the call, not the build.
		return func(context.Context, string, string) (net.Conn, error) {
			return nil, fmt.Errorf("fingerprint: bad proxy %q: %w", proxyRaw, err)
		}
	}
	d := baseDialer()
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		Logf("[fingerprint] dial %s through %s proxy %s", network, u.Scheme, u.Host)
		switch u.Scheme {
		case "socks5", "socks5h":
			var auth *proxy.Auth
			if u.User != nil {
				auth = &proxy.Auth{User: u.User.Username()}
				if p, ok := u.User.Password(); ok {
					auth.Password = p
				}
			}
			sd, err := proxy.SOCKS5(network, u.Host, auth, d)
			if err != nil {
				return nil, fmt.Errorf("fingerprint: socks5 dialler: %w", err)
			}
			if cd, ok := sd.(ctxDialer); ok {
				return cd.DialContext(ctx, network, addr)
			}
			return sd.Dial(network, addr)
		case "http", "https":
			return dialHTTPProxy(ctx, d, u, network, addr)
		default:
			return nil, fmt.Errorf("fingerprint: unsupported proxy scheme %q", u.Scheme)
		}
	}
}

// tlsStateConn wraps a *utls.UConn so the standard library http.Transport
// recognises it as a connectionStater and can upgrade the connection to
// HTTP/2.
//
// utls.Conn.ConnectionState() returns a utls.ConnectionState, a different type
// from tls.ConnectionState. The standard library reads the negotiated ALPN
// protocol only out of a tls.ConnectionState (net/http transport.go), so
// without this wrapper an "h2" ALPN result stays invisible and the connection
// keeps running HTTP/1.1.
type tlsStateConn struct {
	*utls.UConn
}

// ConnectionState converts the uTLS connection state into the standard library
// tls.ConnectionState. The field names line up one to one; the uTLS struct only
// carries a few extra fields (ALPS, ECH, TLSUnique) the standard library has no
// equivalent for.
func (c tlsStateConn) ConnectionState() tls.ConnectionState {
	cs := c.UConn.ConnectionState()
	return tls.ConnectionState{
		Version:                     cs.Version,
		HandshakeComplete:           cs.HandshakeComplete,
		DidResume:                   cs.DidResume,
		CipherSuite:                 cs.CipherSuite,
		NegotiatedProtocol:          cs.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  cs.NegotiatedProtocolIsMutual,
		ServerName:                  cs.ServerName,
		PeerCertificates:            cs.PeerCertificates,
		VerifiedChains:              cs.VerifiedChains,
		SignedCertificateTimestamps: cs.SignedCertificateTimestamps,
		OCSPResponse:                cs.OCSPResponse,
	}
}

// Transport returns an http.Transport that performs its TLS handshake through
// uTLS, rotating the ClientHello profile per connection. dial opens the raw
// connection; caPool, when non-nil, is an extra trust store (the recording
// proxy's CA, say). insecure skips certificate verification.
func Transport(dial DialFunc, caPool *x509.CertPool, insecure bool) *http.Transport {
	if dial == nil {
		dial = Direct()
	}
	return &http.Transport{
		DisableKeepAlives: true,
		// Accept-Encoding is written per request by profileRoundTripper (which
		// also decodes the answer), so the transport must not append its own
		// "gzip" value on top of the browser set.
		DisableCompression: true,
		// ForceAttemptHTTP2 makes the standard library honour an "h2" ALPN
		// result even though a custom DialTLSContext is set. Without it the
		// library stays conservative (see net/http protocols()) and keeps the
		// connection on HTTP/1.1. The upgrade itself is driven by the ALPN
		// protocol uTLS negotiated, read back from the connection's TLS state.
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: handshakeTimeout,
		// Plain HTTP targets never reach DialTLSContext, so they need the same
		// dialer: without this the gate (intercept.PinnedDialer) is bypassed
		// for http:// URLs and the approval rules never see the egress.
		DialContext: dial,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			// Prefer the browser chosen at RoundTrip time (see profileRoundTripper);
			// fall back to the rotation when the transport is used unwrapped.
			b, ok := ctx.Value(browserCtxKey{}).(browser)
			if !ok {
				b = nextBrowser()
			}
			uc := utls.UClient(conn, &utls.Config{
				ServerName:         host,
				RootCAs:            caPool,
				InsecureSkipVerify: insecure,
				// Chrome advertises h2 first, then HTTP/1.1. Matching that
				// ALPN set is part of not standing out from a real browser.
				NextProtos: []string{"h2", "http/1.1"},
			}, b.id)
			_ = uc.SetDeadline(time.Now().Add(handshakeTimeout))
			if err := uc.HandshakeContext(ctx); err != nil {
				conn.Close()
				return nil, err
			}
			_ = uc.SetDeadline(time.Time{})
			return &h2Conn{tlsStateConn: tlsStateConn{uc}}, nil
		},
	}
}

// UpstreamTLS returns the hook go-mitmproxy's SetUpstreamTLSDialer expects: a
// function that completes the upstream TLS handshake through uTLS instead of
// crypto/tls. The recording proxy re-originates every captured request, so
// without this hook the target would see the Go standard library's ClientHello
// — a fixed extension order, curve and cipher list — instead of a browser's.
//
// The profile comes from the same rotating pool Transport uses. Certificate
// verification is skipped to mirror the recording proxy's SslInsecure option
// (traffic.go); targets with odd chains would otherwise fail here.
func UpstreamTLS() func(ctx context.Context, raw net.Conn, chi *tls.ClientHelloInfo) (mproxy.UpstreamTLSConn, error) {
	return func(ctx context.Context, raw net.Conn, chi *tls.ClientHelloInfo) (mproxy.UpstreamTLSConn, error) {
		b := nextBrowser()
		serverName := ""
		if chi != nil {
			serverName = chi.ServerName
		}
		uc := utls.UClient(raw, &utls.Config{
			ServerName: serverName,
			// Chrome advertises h2 first, then HTTP/1.1. Matching that ALPN
			// set is part of not standing out from a real browser.
			NextProtos:         []string{"h2", "http/1.1"},
			InsecureSkipVerify: true,
		}, b.id)
		_ = uc.SetDeadline(time.Now().Add(handshakeTimeout))
		if err := uc.HandshakeContext(ctx); err != nil {
			raw.Close()
			return nil, err
		}
		_ = uc.SetDeadline(time.Time{})
		Logf("[fingerprint] upstream TLS via %s profile", b.name)
		// h2Conn rewrites the h2 first flight; the embedded tlsStateConn still
		// converts the uTLS connection state into the standard library one, which
		// is what the proxy reads back for the flow record.
		return &h2Conn{tlsStateConn: tlsStateConn{uc}}, nil
	}
}

// profileRoundTripper sets the User-Agent header from the same browser profile
// the TLS handshake will use. It picks the profile, stashes it in the request
// context so Transport's DialTLSContext reuses it, and writes the matching
// User-Agent. Without this the request would carry whatever UA the caller set
// (or the Go default), unconnected to the ClientHello.
type profileRoundTripper struct {
	base http.RoundTripper
}

// RoundTrip chooses a browser profile, writes its User-Agent and Client Hints
// onto the request and hands the profile to the wrapped transport through the
// context. It also fills in the Accept headers and Sec-Fetch metadata a real
// browser sends on a navigation, and decodes the answer, because setting
// Accept-Encoding by hand takes the standard library out of the compression
// business (see Transport's DisableCompression).
func (w *profileRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	b := nextBrowser()
	Logf("[fingerprint] request %s %s uses profile %s", req.Method, req.URL, b.name)
	r2 := req.Clone(context.WithValue(req.Context(), browserCtxKey{}, b))
	// The User-Agent must go through Header.Set: the standard library writes
	// that one header itself and looks it up by its canonical key, so a
	// lowercase map entry would make it fall back to the Go default.
	r2.Header.Set("User-Agent", b.ua)
	setLower(r2.Header, "accept-encoding", b.ae)
	setLower(r2.Header, "accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")
	setLower(r2.Header, "accept-language", "en-US,en;q=0.9")
	setLower(r2.Header, "upgrade-insecure-requests", "1")
	setLower(r2.Header, "sec-fetch-site", secFetchSite(r2))
	setLower(r2.Header, "sec-fetch-mode", "navigate")
	setLower(r2.Header, "sec-fetch-dest", "document")
	if b.chUa != "" {
		setLower(r2.Header, "sec-ch-ua", b.chUa)
		setLower(r2.Header, "sec-ch-ua-mobile", b.mobile)
		setLower(r2.Header, "sec-ch-ua-platform", b.platform)
		// Chromium sends the HTTP Priority header on navigations (draft-fielding-
		// http-priority / RFC 9218); Firefox and Safari do not. chUa is set only
		// for the Chromium profiles, so it doubles as the "is Chromium" signal.
		setLower(r2.Header, "priority", "u=0, i")
	}

	resp, err := w.base.RoundTrip(r2)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		if enc := resp.Header.Get("Content-Encoding"); enc != "" {
			body, err := decodeBody(resp.Body, enc)
			if err != nil {
				resp.Body.Close()
				return nil, err
			}
			resp.Body = body
			resp.Uncompressed = true
		}
	}
	return resp, nil
}

// setLower stores a header under its canonical key. The map key casing is
// invisible on HTTP/2 (names are lowercase on the wire anyway) and on
// HTTP/1.1 the standard library still looks several headers up by their
// canonical key — Accept-Encoding above all: a lowercase-only entry makes the
// transport think the caller set nothing and replace the value with its own
// default ("gzip, br" since Go 1.27 bundles brotli). A header the caller
// already set — under any casing — wins.
func setLower(h http.Header, lower, value string) {
	if _, ok := h[textproto.CanonicalMIMEHeaderKey(lower)]; ok {
		return
	}
	h[textproto.CanonicalMIMEHeaderKey(lower)] = []string{value}
}

// secFetchSite mirrors the Sec-Fetch-Site a real browser computes from the
// referrer: none when the request carries no Referer (a first visit or a typed
// URL), same-origin when the referrer shares the host, same-site when it shares
// the registrable domain, cross-site otherwise.
func secFetchSite(req *http.Request) string {
	ref := req.Header.Get("Referer")
	if ref == "" {
		return "none"
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return "cross-site"
	}
	target := req.URL.Hostname()
	if ru.Hostname() == target {
		return "same-origin"
	}
	if etldPlusOne(ru.Hostname()) == etldPlusOne(target) {
		return "same-site"
	}
	return "cross-site"
}

// etldPlusOne reduces a host to its registrable domain (example.com for
// www.example.com), falling back to the host itself when the public suffix
// list has no entry.
func etldPlusOne(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if eTLD, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return eTLD
	}
	return host
}

// decodeBody wraps rc with the decoders named by Content-Encoding. Per
// RFC 9110 §8.4 the header lists the codings in application order, so the
// last one listed is the outermost layer and gets peeled first. Only the
// encodings advertised in Accept-Encoding are handled — anything else is an
// error the caller should surface.
func decodeBody(rc io.ReadCloser, encoding string) (io.ReadCloser, error) {
	if encoding == "" {
		return rc, nil
	}
	closers := []io.Closer{rc}
	var out io.ReadCloser = rc
	encodings := strings.Split(encoding, ",")
	for i := len(encodings) - 1; i >= 0; i-- {
		switch strings.ToLower(strings.TrimSpace(encodings[i])) {
		case "", "identity":
			continue
		case "gzip":
			zr, err := gzip.NewReader(out)
			if err != nil {
				return nil, err
			}
			out, closers = zr, append(closers, zr)
		case "br":
			// andybalholm's brotli reader keeps no state worth closing.
			out = closerAdapter{Reader: brotli.NewReader(out)}
		case "deflate":
			dr, err := inflateDeflate(out)
			if err != nil {
				return nil, err
			}
			out, closers = dr, append(closers, dr)
		case "zstd":
			zr, err := zstd.NewReader(out)
			if err != nil {
				return nil, err
			}
			// klauspost's zstd decoder Close returns nothing but must still
			// run to release the decoder's window buffers, so the adapter has
			// to go into closers just like the gzip/deflate readers do.
			ca := closerAdapter{Reader: zr, close: zr.Close}
			out, closers = ca, append(closers, ca)
		default:
			return nil, fmt.Errorf("fingerprint: unsupported content encoding %q", encodings[i])
		}
	}
	return &closingReader{Reader: out, closers: closers}, nil
}

// inflateDeflate decodes a "deflate" body. Servers send it either raw
// (RFC 1951) or zlib-wrapped (RFC 1950); the two-byte zlib header tells them
// apart.
func inflateDeflate(rc io.ReadCloser) (io.ReadCloser, error) {
	br := bufio.NewReader(rc)
	head, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(head) == 2 && head[0]&0x0f == 8 && ((uint16(head[0])<<8)|uint16(head[1]))%31 == 0 {
		return zlib.NewReader(br)
	}
	return flate.NewReader(br), nil
}

// closingReader closes every decoder it wraps — plus the body underneath —
// when the response body is closed.
type closingReader struct {
	io.Reader
	closers []io.Closer
}

func (c *closingReader) Close() error {
	var err error
	for _, cl := range c.closers {
		if e := cl.Close(); e != nil {
			err = e
		}
	}
	return err
}

// closerAdapter turns readers whose Close does not return an error (brotli,
// zstd) into io.ReadCloser.
type closerAdapter struct {
	io.Reader
	close func()
}

func (a closerAdapter) Close() error {
	if a.close != nil {
		a.close()
	}
	return nil
}

// RoundTripper returns an http.RoundTripper that performs the TLS handshake
// through uTLS and sets a browser-matching User-Agent. It is Transport wrapped
// so the header and the ClientHello are drawn from one profile per request.
func RoundTripper(dial DialFunc, caPool *x509.CertPool, insecure bool) http.RoundTripper {
	return &profileRoundTripper{base: Transport(dial, caPool, insecure)}
}

// ProfiledRoundTripper is RoundTripper on top of a caller-supplied transport
// instead of a fresh one. It installs the per-dial dialer and the uTLS
// DialTLSContext onto base — keeping base's connection pooling, HTTP/2 and
// timeout settings — and shapes every request with a rotating browser profile,
// so the User-Agent and the ClientHello still come from one profile per
// request. Use it when the caller needs the standard library transport's
// connection reuse (notification delivery bursts through Tor, for one) rather
// than the DisableKeepAlives transport RoundTripper builds. dial may resolve a
// proxy per dial; caPool and insecure are fixed to the system trust store and
// verification on, matching the direct-egress default.
func ProfiledRoundTripper(dial DialFunc, base *http.Transport) http.RoundTripper {
	if dial == nil {
		dial = Direct()
	}
	base.DialContext = dial
	base.DialTLSContext = Transport(dial, nil, false).DialTLSContext
	return &profileRoundTripper{base: base}
}

// dialHTTPProxy tunnels to addr through an HTTP(S) proxy with a CONNECT request.
func dialHTTPProxy(ctx context.Context, d *net.Dialer, pu *url.URL, network, addr string) (net.Conn, error) {
	var conn net.Conn
	var err error
	if pu.Scheme == "https" {
		conn, err = tls.Dial("tcp", pu.Host, nil)
	} else {
		conn, err = d.DialContext(ctx, network, pu.Host)
	}
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if pu.User != nil {
		user := pu.User.Username()
		pass, _ := pu.User.Password()
		req += "Proxy-Authorization: Basic " +
			base64.StdEncoding.EncodeToString([]byte(user+":"+pass)) + "\r\n"
	}
	req += "Proxy-Connection: keep-alive\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: "CONNECT"})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("fingerprint: proxy CONNECT read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("fingerprint: proxy CONNECT returned %s", resp.Status)
	}
	return conn, nil
}

func baseDialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
}
