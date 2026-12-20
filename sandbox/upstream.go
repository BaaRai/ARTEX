package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Upstream (corporate) proxy support for the per-task egress proxy.
//
// The policy decision never moves: ResolveAndCheck runs first and pins the
// resolved target IP, and only an ALLOWED flow is handed to the upstream
// transport. The upstream is pure dial transport; a transport failure is
// audited as "error", an explicit upstream refusal as "upstream_refused"
// with a bounded detail, and neither ever widens scope. Credentials in the upstream URL
// stay inside the egress container and never reach the worker.
//
// The parser is a local twin of traffic.ValidateProxyURL (same accepted
// schemes) so this package, and the artex-egress-proxy binary, do not link
// the traffic store.

// ParseUpstreamProxy parses the optional upstream proxy URL
// (http/https/socks5, optional user:pass). Empty input means direct dial.
func ParseUpstreamProxy(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		// The *url.Error text quotes the offending URL verbatim, password
		// included, and this error path ends in log.Fatalf inside the
		// egress container: report the reason against a redacted URL.
		inner := err
		if ue, ok := err.(*url.Error); ok && ue.Err != nil {
			inner = ue.Err
		}
		return nil, fmt.Errorf("parse upstream proxy %q: %w", redactProxyURL(raw), inner)
	}
	switch u.Scheme {
	case "http", "https", "socks5":
	case "":
		return nil, fmt.Errorf("upstream proxy %q is missing a scheme (use http://, https://, or socks5://)", redactProxyURL(raw))
	default:
		return nil, fmt.Errorf("unsupported upstream proxy scheme %q (use http, https, or socks5)", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream proxy %q is missing a host", redactProxyURL(raw))
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("upstream proxy %q has an empty host", redactProxyURL(raw))
	}
	// Deliberately no stricter checks here: Settings persists anything
	// traffic.ValidateProxyURL accepts, and the panel-side validator allows
	// https IP literals, empty usernames, and overlong credentials. The
	// sandbox must not crash-loop its egress proxy on input the platform
	// legally produced, so those shapes fail per-dial (audited "error") in
	// the handshake code instead.
	return u, nil
}

// redactProxyURL masks userinfo credentials best-effort so parse-failure
// messages can reach the container log without leaking a password. Uses
// url.URL.Redact when the URL parses; otherwise strips the userinfo span
// textually (the parse-failure case is exactly where Redact is unavailable).
func redactProxyURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		if _, hasPw := u.User.Password(); hasPw {
			u.User = url.UserPassword(u.User.Username(), "xxxxx")
		}
		return u.String()
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		// No scheme separator: mask a user:pass span anyway, so a corrupted
		// or legacy stored value cannot ride a parse-failure message with
		// its credential (every app write path requires a parseable URL).
		if c := strings.IndexByte(raw, ':'); c >= 0 {
			if at := strings.LastIndexByte(raw, '@'); at > c {
				return raw[:c] + ":***" + raw[at:]
			}
		}
		return raw
	}
	rest := raw[i+3:]
	auth := rest
	if p := strings.IndexByte(rest, '/'); p >= 0 {
		auth = rest[:p]
	}
	at := strings.LastIndexByte(auth, '@')
	if at < 0 {
		// The userinfo itself can contain '/' (a password fragment), which
		// hides the real '@' from the span above; fall back to the last '@'
		// in the whole remainder, requiring a userinfo shape (a ':' in the
		// span) so a host-only string stays legible.
		if at = strings.LastIndexByte(rest, '@'); at >= 0 && !strings.Contains(rest[:at], ":") {
			at = -1
		}
	}
	if at >= 0 {
		return raw[:i+3] + "[REDACTED]" + rest[at:]
	}
	return raw
}

// UpstreamLabel renders the upstream for logs and audit lines without
// credentials: host:port with the scheme default port applied, or "direct".
func UpstreamLabel(u *url.URL) string {
	if u == nil {
		return "direct"
	}
	h := u.Hostname()
	port := u.Port()
	if port == "" {
		port = strconv.Itoa(defaultUpstreamPort(u.Scheme))
	}
	// Scheme included: audit lines must identify WHICH transport carried the
	// bytes (http tunnel vs socks5 vs TLS); credentials are never part of it.
	return u.Scheme + "://" + net.JoinHostPort(h, port)
}

// maskUpstreamForms replaces every textual form of the upstream address in
// transport error text before it rides a worker-visible error: the worker
// never receives the upstream address (SANDBOX.md), and the net and x509
// error texts embed it in several shapes — the scheme://host:port label, the
// bare host:port dial target (bracketed for IPv6), and the bare hostname.
// The proxy-only audit detail keeps the unmasked reason.
func maskUpstreamForms(s string, u *url.URL) string {
	if u == nil {
		return s
	}
	for _, form := range []string{UpstreamLabel(u), u.Host, u.Hostname()} {
		if form != "" {
			s = strings.ReplaceAll(s, form, "[upstream]")
		}
	}
	return s
}

// scrubUpstreamAddr removes the resolved socket address a dial error
// carries: for a hostname upstream, Go dials the RESOLVED address and
// embeds it in the error text, and maskUpstreamForms can only mask the
// textual forms of the configured URL the operator typed. The worker sees
// the transport reason with the upstream's socket address masked like
// every other form of it.
func scrubUpstreamAddr(err error, s string) string {
	var oe *net.OpError
	if !errors.As(err, &oe) {
		return s
	}
	for _, a := range []net.Addr{oe.Addr, oe.Source} {
		if a == nil {
			continue
		}
		s = strings.ReplaceAll(s, a.String(), "[upstream]")
		if tcp, ok := a.(*net.TCPAddr); ok {
			s = strings.ReplaceAll(s, tcp.IP.String(), "[upstream]")
		}
	}
	return s
}

func defaultUpstreamPort(scheme string) int {
	switch scheme {
	case "https":
		return 443
	case "socks5":
		return 1080
	default:
		return 80
	}
}

// dialUpstream establishes a tunnel to host:port THROUGH policy.Upstream,
// after the caller already passed the scope policy. The returned conn
// carries exactly the target stream (upstream protocol framing consumed).
// UpstreamRefused is an explicit refusal by the upstream proxy itself: a
// CONNECT status line outside 2xx, a SOCKS5 REP, or a SOCKS5 auth
// rejection. It unwraps to ErrEgressUpstream so the handlers answer the
// worker with 502 / SOCKS 0x05 (not the policy-deny 403 / 0x02 shape), and
// carries the bounded, control-char-stripped Summary the audit records as
// the upstream_refused decision's detail.
type UpstreamRefused struct{ Summary string }

func (e *UpstreamRefused) Error() string { return "upstream refused: " + e.Summary }
func (e *UpstreamRefused) Unwrap() error { return ErrEgressUpstream }

// upstreamDetailBytes bounds the audit detail so a chatty error page cannot
// inflate every audit line.
const upstreamDetailBytes = 256

// upstreamPassword returns the configured upstream password, if any: the
// refusal Summary must be scrubbed before it is bounded and before it is
// embedded in the error the handler writes to the worker, so no sink ever
// sees the raw credential.
func upstreamPassword(u *url.URL) string {
	if u != nil && u.User != nil {
		if pw, ok := u.User.Password(); ok {
			return pw
		}
	}
	return ""
}

// upstreamSecrets returns the credential forms that can surface in an
// upstream's diagnostics: the raw password and the base64 Basic token the
// CONNECT request carries. Both are scrubbed from refusal summaries and
// malformed-status errors before they are bounded.
func upstreamSecrets(u *url.URL) []string {
	pw := upstreamPassword(u)
	var secrets []string
	if pw != "" {
		secrets = append(secrets, pw)
	}
	if u != nil && u.User != nil {
		user := u.User.Username()
		if user != "" || pw != "" {
			secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(user+":"+pw)))
		}
	}
	return secrets
}

// scrubSecrets replaces every credential form, longest-first: a password
// that is a contiguous substring of its own Basic token would otherwise
// break the token occurrence before the token scrub can match, leaving a
// base64-recoverable fragment in the summary.
func scrubSecrets(s string, secrets []string) string {
	ordered := append([]string(nil), secrets...)
	sort.SliceStable(ordered, func(i, j int) bool { return len(ordered[i]) > len(ordered[j]) })
	for _, secret := range ordered {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "***")
		}
	}
	return s
}

// briefUpstream flattens an upstream's status line and error-page body into
// one bounded single-line summary. The credential forms are replaced BEFORE
// the byte bound is applied: truncating first can cut a credential
// mid-string and leave an unscrubbed fragment behind.
func briefUpstream(status, body string, secrets ...string) string {
	s := strings.TrimSpace(status)
	if t := strings.TrimSpace(body); t != "" {
		s += " | " + t
	}
	s = scrubSecrets(s, secrets)
	s = strings.Map(func(r rune) rune {
		switch {
		case r == '\r' || r == '\n' || r == '	':
			return ' '
		case r < 0x20 || r == 0x7f:
			return -1
		}
		return r
	}, s)
	// Scrub again after control stripping: a credential interleaved with
	// control characters survives the pre-strip ReplaceAll and re-joins
	// into the literal secret once they are removed.
	s = scrubSecrets(s, secrets)
	if len(s) > upstreamDetailBytes {
		s = s[:upstreamDetailBytes]
		for len(s) > 0 {
			// An incomplete trailing sequence decodes as (RuneError, 1); a
			// literal U+FFFD is (RuneError, 3) and stays. Never end mid-rune;
			// the audit line's JSON stays valid.
			if r, w := utf8.DecodeLastRuneInString(s); r == utf8.RuneError && w <= 1 {
				s = s[:len(s)-1]
				continue
			}
			break
		}
	}
	return s
}

func dialUpstream(ctx context.Context, p *EgressPolicy, host string, port int) (net.Conn, error) {
	u := p.Upstream
	dialFn := p.Dialer
	if dialFn == nil {
		d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	upAddr := net.JoinHostPort(u.Hostname(), upPortStr(u))
	c, err := dialFn(ctx, "tcp", upAddr)
	if err != nil {
		return nil, fmt.Errorf("dial upstream %s: %w", UpstreamLabel(u), err)
	}
	// Request cancellation must interrupt the handshakes below: they wait
	// on socket deadlines, and with no context deadline a client
	// disconnect would otherwise stall them to the fallback window, and
	// a late tunnel must never reach a cancelled request. The hook is
	// disarmed before any successful return, so it can never touch the
	// connection after ownership passes to the relay. It owns the raw
	// connection in its own variable: the TLS branch below reassigns c,
	// and a closure reading c would race that write. The deadline on the
	// raw conn covers the TLS I/O as well (the handshake reads and
	// writes through it), so both schemes behave the same.
	raw := c
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Now()) })
	defer stop()
	if u.Scheme == "https" {
		// ServerName takes the upstream host verbatim: a hostname is
		// verified and sent as SNI; an IP literal (which Settings can hold)
		// makes crypto/tls verify IP SANs and omit SNI, the RFC 6066 rule.
		c = tls.Client(c, &tls.Config{ServerName: u.Hostname()})
		_ = c.SetDeadline(deadlineFromCtx(ctx, 15*time.Second))
		if err := c.(*tls.Conn).HandshakeContext(ctx); err != nil {
			c.Close()
			return nil, fmt.Errorf("tls handshake to upstream %s: %w", UpstreamLabel(u), err)
		}
	}
	switch u.Scheme {
	case "socks5":
		return dialUpstreamSOCKS5(ctx, c, u, host, port)
	default:
		return dialUpstreamCONNECT(ctx, c, u, host, port)
	}
}

func upPortStr(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	return strconv.Itoa(defaultUpstreamPort(u.Scheme))
}

func deadlineFromCtx(ctx context.Context, def time.Duration) time.Time {
	if dl, ok := ctx.Deadline(); ok {
		return dl
	}
	return time.Now().Add(def)
}

// maxConnectHeadBytes bounds the CONNECT status line plus response headers.
const maxConnectHeadBytes = 8192

// parseHTTPStatus requires exactly three decimal digits, the HTTP/1.x status
// field framing: strconv.Atoi would accept "+200" and "0200", neither of
// which is a valid status code.
func parseHTTPStatus(s string) (int, bool) {
	if len(s) != 3 {
		return 0, false
	}
	n := 0
	for i := 0; i < 3; i++ {
		d := int(s[i]) - int('0')
		if d < 0 || d > 9 {
			return 0, false
		}
		n = n*10 + d
	}
	return n, true
}

// dialUpstreamCONNECT performs an HTTP CONNECT through an http/https upstream
// and returns the raw tunnel.
func dialUpstreamCONNECT(ctx context.Context, c net.Conn, u *url.URL, host string, port int) (net.Conn, error) {
	dl := deadlineFromCtx(ctx, 15*time.Second)
	_ = c.SetDeadline(dl)
	authority := net.JoinHostPort(host, strconv.Itoa(port))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", authority, authority)
	if u.User != nil {
		pw, _ := u.User.Password()
		b.WriteString("Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw)) + "\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(c, b.String()); err != nil {
		c.Close()
		return nil, fmt.Errorf("connect request to upstream: %w", err)
	}
	// Status line and headers are read under a hard byte budget: an
	// upstream that never sends a line ending cannot make this process
	// buffer an unbounded stream (the flood case fails the dial inside
	// the budget instead).
	lim := io.LimitReader(c, maxConnectHeadBytes)
	hr := bufio.NewReaderSize(lim, 1024)
	line, err := hr.ReadString('\n')
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("upstream CONNECT response: %w", err)
	}
	// Status line: HTTP/1.x SP 3-digit code SP reason.
	fields := strings.Fields(strings.TrimRight(line, "\r\n"))
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		c.Close()
		// The line can echo what the proxy sent: scrub and bound it like
		// every other diagnostic, never embed it raw.
		return nil, fmt.Errorf("upstream CONNECT: malformed status line %q", briefUpstream(line, "", upstreamSecrets(u)...))
	}
	// The status field must be exactly three decimal digits: Atoi would
	// accept "+200" or "0200" as a tunnel, and a nonnumeric field as a
	// refusal. Neither is a well-formed response; a malformed status line
	// is a transport failure, never an upstream decision.
	code, framed := parseHTTPStatus(fields[1])
	if !framed {
		c.Close()
		return nil, fmt.Errorf("upstream CONNECT: malformed status line %q", briefUpstream(line, "", upstreamSecrets(u)...))
	}
	if code < 200 || code > 299 {
		// The upstream's error page (a Squid 403 explanation, say) is what
		// an operator needs in the audit; keep a bounded snippet inside the
		// same header budget before closing. The read gets a short window
		// but never extends past the handshake deadline: an appliance
		// that sends the head and keeps the connection open must not
		// stall the worker's 502 and the upstream_refused audit, and the
		// details read must not outlive the caller's deadline.
		snipDL := time.Now().Add(2 * time.Second)
		if dl.Before(snipDL) {
			snipDL = dl
		}
		_ = c.SetDeadline(snipDL)
		// The window runs past 512 by the full credential lengths: a
		// credential split by the window boundary would otherwise reach
		// ReplaceAll as a fragment the full-string scrub cannot match.
		secrets := upstreamSecrets(u)
		window := int64(512)
		for _, s := range secrets {
			window += int64(len(s))
		}
		snip, _ := io.ReadAll(io.LimitReader(hr, window))
		refused := &UpstreamRefused{Summary: briefUpstream(strings.TrimSpace(line), string(snip), secrets...)}
		c.Close()
		return nil, refused
	}
	// Drain headers up to the blank line; the tunnel starts right after.
	for {
		h, err := hr.ReadString('\n')
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("upstream CONNECT headers: %w", err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
	}
	// Hand the tunnel whatever the budget reader already buffered past the
	// header block: no tunnel byte is lost, and tunnel reads are no longer
	// capped by the header budget. A plain reader chain (not a fresh
	// bufio.Reader) so upstreamBufferedConn.Read cannot mistake "not yet buffered"
	// for "nothing carried".
	var carry io.Reader
	if n := hr.Buffered(); n > 0 {
		rest := make([]byte, n)
		if _, err := io.ReadFull(hr, rest); err != nil {
			c.Close()
			return nil, fmt.Errorf("upstream CONNECT head: %w", err)
		}
		carry = io.MultiReader(bytes.NewReader(rest), c)
	}
	_ = c.SetDeadline(time.Time{})
	return &upstreamBufferedConn{Conn: c, r: carry}, nil
}

// dialUpstreamSOCKS5 performs a SOCKS5 CONNECT (RFC 1928, with RFC 1929
// username/password auth when the upstream URL carries credentials) and
// returns the raw tunnel.
func dialUpstreamSOCKS5(ctx context.Context, c net.Conn, u *url.URL, host string, port int) (net.Conn, error) {
	_ = c.SetDeadline(deadlineFromCtx(ctx, 15*time.Second))
	br := bufio.NewReader(c)
	wantAuth := u.User != nil
	method := byte(0x00)
	if wantAuth {
		method = 0x02
	}
	if _, err := c.Write([]byte{0x05, 0x01, method}); err != nil {
		c.Close()
		return nil, fmt.Errorf("socks5 greeting to upstream: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(br, resp); err != nil || resp[0] != 0x05 {
		closeErr(c)
		return nil, fmt.Errorf("socks5 greeting: bad response %v", resp)
	}
	if resp[1] == 0xFF {
		closeErr(c)
		// A complete, valid 0xFF is the upstream's explicit refusal of
		// every method we offered (RFC 1928): an upstream_refused
		// decision like the auth-status refusal below, not a transport
		// error. Only the fixed code enters the summary, never peer text.
		return nil, &UpstreamRefused{Summary: "socks5 upstream rejected all offered auth methods (0xFF)"}
	}
	if resp[1] != method {
		// We offered exactly one method (0x02 with credentials, 0x00
		// without); anything else back is noncompliant. With
		// credentials, never proceed uncredentialed; without them, never
		// proceed while the server still waits for an auth frame we will
		// not send.
		closeErr(c)
		return nil, fmt.Errorf("socks5 upstream selected unexpected auth method 0x%02x (offered 0x%02x)", resp[1], method)
	}
	if wantAuth && resp[1] == 0x02 {
		user := u.User.Username()
		pw, _ := u.User.Password()
		// RFC 1929 auth carries 1-255 byte user and password fields; a
		// Settings-legal URL could violate that shape, so fail the dial
		// (audited), never panic or frame-shift the stream.
		if user == "" || len(user) > 255 || len(pw) > 255 {
			closeErr(c)
			return nil, fmt.Errorf("socks5 upstream: username must be 1-255 bytes and password at most 255 (got %d/%d)", len(user), len(pw))
		}
		req := append([]byte{0x01, byte(len(user))}, user...)
		req = append(req, byte(len(pw)))
		req = append(req, pw...)
		if _, err := c.Write(req); err != nil {
			closeErr(c)
			return nil, fmt.Errorf("socks5 auth: %w", err)
		}
		st := make([]byte, 2)
		if _, err := io.ReadFull(br, st); err != nil {
			// The connection died mid-auth: a transport failure, not an
			// explicit refusal by the upstream.
			closeErr(c)
			return nil, fmt.Errorf("socks5 auth response: %w", err)
		}
		if st[0] != 0x01 {
			// The reply's version byte is framing, not a decision: a
			// wrong-version reply is a transport failure, like the
			// greeting check above and the mid-auth read failure.
			closeErr(c)
			return nil, fmt.Errorf("socks5 auth: bad response version 0x%02x", st[0])
		}
		if st[1] != 0x00 {
			// Well-formed refusal (version verified above): the
			// upstream's decision. The fixed status byte enters the
			// summary, never peer text.
			closeErr(c)
			return nil, &UpstreamRefused{Summary: fmt.Sprintf("socks5 auth refused (status=0x%02x)", st[1])}
		}
	}
	// CONNECT request: domain form for names, IP form for literals.
	req := []byte{0x05, 0x01, 0x00}
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is4() {
			req = append(req, 0x01)
			req = append(req, ip.AsSlice()...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.AsSlice()...)
		}
	} else {
		if len(host) > 255 {
			closeErr(c)
			return nil, fmt.Errorf("socks5 upstream: host %q too long", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	pb := make([]byte, 2)
	binaryPutUint16(pb, uint16(port))
	req = append(req, pb...)
	if _, err := c.Write(req); err != nil {
		closeErr(c)
		return nil, fmt.Errorf("socks5 connect to upstream: %w", err)
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 0x05 {
		closeErr(c)
		return nil, fmt.Errorf("socks5 connect: bad response header %v", hdr)
	}
	// Consume the complete reply (the bound address per ATYP, which
	// RFC 1928 carries even on failure) BEFORE classifying REP: a reply
	// truncated after its four-byte prefix never completed the framing,
	// so it is a transport failure, never an upstream decision.
	switch hdr[3] {
	case 0x01:
		if _, err := io.ReadFull(br, make([]byte, 4+2)); err != nil {
			closeErr(c)
			return nil, fmt.Errorf("socks5 bound address: %w", err)
		}
	case 0x04:
		if _, err := io.ReadFull(br, make([]byte, 16+2)); err != nil {
			closeErr(c)
			return nil, fmt.Errorf("socks5 bound address: %w", err)
		}
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			closeErr(c)
			return nil, fmt.Errorf("socks5 bound address: %w", err)
		}
		if _, err := io.ReadFull(br, make([]byte, int(l)+2)); err != nil {
			closeErr(c)
			return nil, fmt.Errorf("socks5 bound address: %w", err)
		}
	default:
		closeErr(c)
		return nil, fmt.Errorf("socks5 connect: unknown ATYP 0x%02x", hdr[3])
	}
	if hdr[1] != 0x00 {
		closeErr(c)
		return nil, &UpstreamRefused{Summary: fmt.Sprintf("socks5 upstream refused CONNECT (REP=0x%02x)", hdr[1])}
	}
	_ = c.SetDeadline(time.Time{})
	return &upstreamBufferedConn{Conn: c, r: br}, nil
}

func closeErr(c net.Conn) { _ = c.Close() }

func binaryPutUint16(b []byte, v uint16) { b[0] = byte(v >> 8); b[1] = byte(v) }

// upstreamBufferedConn keeps any bytes the handshake reader pulled past the framing.
// r is the carry-over stream (nil when the handshake buffered nothing):
// reads drain r until its EOF, then fall through to the raw conn.
type upstreamBufferedConn struct {
	net.Conn
	r io.Reader
}

func (b *upstreamBufferedConn) Read(p []byte) (int, error) {
	if b.r != nil {
		n, err := b.r.Read(p)
		if n > 0 {
			return n, nil
		}
		if errors.Is(err, io.EOF) {
			b.r = nil
		} else {
			return 0, err
		}
	}
	return b.Conn.Read(p)
}

// CloseWrite preserves the relay's half-close semantics through the tunnel:
// it delegates to the underlying conn when that supports it (plain TCP),
// and falls back to a full Close otherwise (a TLS-tunneled upstream has no
// mid-stream half-close; the proxy ends the tunnel on its own FIN path).
func (b *upstreamBufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return b.Conn.Close()
}
