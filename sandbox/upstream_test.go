package sandbox

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// --- ParseUpstreamProxy -----------------------------------------------------

func TestParseUpstreamProxy(t *testing.T) {
	tests := []struct {
		name         string
		raw          string
		wantNil      bool
		wantErr      bool
		want         string // expected UpstreamLabel, "" = don't check
		wantNoSecret string // for wantErr: error text must not contain this
	}{
		{name: "empty is direct", raw: "", wantNil: true},
		{name: "blank is direct", raw: "   ", wantNil: true},
		{name: "http no auth", raw: "http://proxy.corp:3128", want: "http://proxy.corp:3128"},
		{name: "http default port", raw: "http://proxy.corp", want: "http://proxy.corp:80"},
		{name: "https default port", raw: "https://proxy.corp", want: "https://proxy.corp:443"},
		{name: "socks5 default port", raw: "socks5://proxy.corp", want: "socks5://proxy.corp:1080"},
		{name: "credentials stripped from label", raw: "http://usr:p%40ss@proxy.corp:3128", want: "http://proxy.corp:3128"},
		{name: "surrounding space trimmed", raw: "  http://proxy.corp:3128 ", want: "http://proxy.corp:3128"},
		{name: "missing scheme", raw: "proxy.corp:3128", wantErr: true},
		{name: "unknown scheme", raw: "socks4://proxy.corp:1080", wantErr: true},
		{name: "no host", raw: "http://", wantErr: true},
		// Shapes Settings can legally persist must PARSE; they fail per-dial
		// in the handshake (see TestUpstreamSocks5BadCredentialShape), never
		// by crash-looping the task's egress proxy.
		{name: "https with IP literal parses", raw: "https://10.0.0.1:3128", want: "https://10.0.0.1:3128"},
		{name: "https with hostname ok", raw: "https://proxy.corp:8443", want: "https://proxy.corp:8443"},
		{name: "empty username with password parses", raw: "http://:pw@proxy.corp:3128", want: "http://proxy.corp:3128"},
		{name: "username too long parses", raw: "http://" + strings.Repeat("u", 256) + "@pw@x@proxy.corp:3128"},
		{name: "password too long parses", raw: "http://u:" + strings.Repeat("p", 256) + "@proxy.corp:3128"},
		// Parse-failure text reaches log.Fatalf in the egress container, so the
		// raw URL (password included) must never be part of the error.
		{name: "parse failure hides password", raw: "http://usr:sup3rs3cr3t@exa mple.com:3128", wantErr: true, wantNoSecret: "sup3rs3cr3t"},
		{name: "missing host hides password", raw: "http://usr:sup3rs3cr3t@", wantErr: true, wantNoSecret: "sup3rs3cr3t"},
		{name: "missing scheme hides password", raw: "usr:sup3rs3cr3t@proxy.internal:3128", wantErr: true, wantNoSecret: "sup3rs3cr3t"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := ParseUpstreamProxy(tt.raw)
			switch {
			case tt.wantNil:
				if err != nil || u != nil {
					t.Fatalf("want nil,nil got %v,%v", u, err)
				}
			case tt.wantErr:
				if err == nil {
					t.Fatalf("want error, got %v", u)
				}
				if tt.wantNoSecret != "" && strings.Contains(err.Error(), tt.wantNoSecret) {
					t.Fatalf("error text leaks credential %q: %v", tt.wantNoSecret, err)
				}
			default:
				if err != nil {
					t.Fatalf("parse %q: %v", tt.raw, err)
				}
				if tt.want != "" && UpstreamLabel(u) != tt.want {
					t.Fatalf("label = %q, want %q", UpstreamLabel(u), tt.want)
				}
			}
		})
	}
}

// --- fake upstream transports -----------------------------------------------

func mustListener(t *testing.T) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln, ln.Addr().String()
}

func upstreamFrom(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := ParseUpstreamProxy(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	if u == nil {
		t.Fatalf("parse %q: want non-nil", raw)
	}
	return u
}

// httpProxyRequest is a minimal proxied-request parse for the fake corporate
// server (request line + headers; CONNECT carries no body).
type httpProxyRequest struct {
	method    string
	authority string
	header    textproto.MIMEHeader
}

func httpReadRequest(br *bufio.Reader) (*httpProxyRequest, error) {
	tp := textproto.NewReader(br)
	line, err := tp.ReadLine()
	if err != nil {
		return nil, err
	}
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 2 {
		return nil, fmt.Errorf("bogus request line %q", line)
	}
	hdr, err := tp.ReadMIMEHeader()
	if err != nil {
		return nil, err
	}
	return &httpProxyRequest{method: parts[0], authority: parts[1], header: hdr}, nil
}

func testResolver() func(context.Context, string) ([]netip.Addr, error) {
	return func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "api.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		case "blocked.example":
			return []netip.Addr{netip.MustParseAddr("93.184.216.35")}, nil
		}
		return nil, fmt.Errorf("unexpected lookup %q", host)
	}
}

func newPolicyWithUpstream(t *testing.T, raw string, logger *EgressLogger) *EgressPolicy {
	t.Helper()
	p, err := NewEgressPolicy("up-test", []string{"api.example"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = testResolver()
	if raw != "" {
		p.Upstream = upstreamFrom(t, raw)
	}
	return p
}

func newTempLogger(t *testing.T) (*EgressLogger, *string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "egress.jsonl")
	lg := NewEgressLogger("up-test", path, io.Discard)
	t.Cleanup(lg.Close)
	return lg, &path
}

func readAuditLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("bad audit line %q: %v", line, err)
		}
		out = append(out, m)
	}
	return out
}

// dialAllowed performs the full client dance against the returned conn: for
// an HTTP CONNECT upstream the conn IS the tunnel, so the first write must
// arrive verbatim and the echo must come back.
func tunnelRoundTrip(t *testing.T, conn net.Conn) {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatalf("tunnel write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("tunnel read: %v", err)
	}
	if string(buf) != "PING" {
		t.Fatalf("tunnel echo = %q, want PING", buf)
	}
}

// --- HTTP CONNECT upstream ----------------------------------------------------

func TestUpstreamHTTPConnect(t *testing.T) {
	ln, addr := mustListener(t)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("usr:pw"))
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := httpReadRequest(br)
		if err != nil {
			return
		}
		// The proxy must CONNECT to the PINNED literal, never re-resolve the
		// name (the pin is the decision; upstream transport must not drift).
		if req.method != "CONNECT" || req.authority != "93.184.216.34:443" {
			c.Write([]byte("HTTP/1.1 400 bogus\r\n\r\n"))
			return
		}
		if req.header.Get("Proxy-Authorization") != wantAuth {
			c.Write([]byte("HTTP/1.1 407 nope\r\n\r\n"))
			return
		}
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		_, _ = io.Copy(c, br)
	}()

	lg, _ := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://usr:pw@"+addr, lg)
	conn, ip, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	if ip.String() != "93.184.216.34" {
		t.Fatalf("pinned ip = %s", ip)
	}
	tunnelRoundTrip(t, conn)
	_ = conn.Close()
	// The allow/bytes line belongs to the relay handler, asserted end-to-end
	// in TestProxyConnectAuditCarriesUpstream; DialPinned alone only audits
	// deny/error rows.
}

// TestProxyPlainHTTPCarriesUpstream covers the plain-HTTP path with an
// upstream: unlike CONNECT, plain HTTP carries target semantics THROUGH the
// upstream (absolute URI + Host header must stay the hostname for virtual
// hosting), so only the tunnel is pinned while the forwarded request names
// the host. The audit line must still record host, pinned IP and upstream.
func TestProxyPlainHTTPCarriesUpstream(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
	CONNECTPHASE:
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break CONNECTPHASE
			}
			if strings.HasPrefix(line, "CONNECT ") && !strings.Contains(line, "93.184.216.34:80") {
				c.Write([]byte("HTTP/1.1 403 unexpected authority\r\n\r\n"))
				return
			}
		}
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		req, err := httpReadRequest(br)
		if err != nil {
			return
		}
		// Past the tunnel the far end is the ORIGIN: the forwarded request
		// must be origin-form ("/x") with the Host header carrying the
		// ORIGINAL name — proving the pin applies to the tunnel, not HTTP
		// semantics.
		if req.method != "GET" || req.authority != "/x" || req.header.Get("Host") != "api.example" {
			c.Write([]byte("HTTP/1.1 400 unexpected proxied request\r\n\r\n"))
			return
		}
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"))
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://"+addr, lg)
	ts := httptest.NewServer(NewEgressProxy(p))
	defer ts.Close()

	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) {
			u, _ := url.Parse(ts.URL)
			return u, nil
		},
	}}
	resp, err := client.Get("http://api.example/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello" {
		t.Fatalf("body = %q", body)
	}
	lines := readAuditLines(t, *path)
	if len(lines) != 1 {
		t.Fatalf("audit lines = %d, want 1", len(lines))
	}
	m := lines[0]
	if m["decision"] != "allow" || m["protocol"] != "http" || m["upstream"] != "http://"+addr || m["resolved_ip"] != "93.184.216.34" {
		t.Fatalf("audit = %v", m)
	}
}

// TestProxyPlainHTTPUpstreamOriginForms pins review blocker 3: past the
// tunnel the peer is the origin, so the forwarded request line must be
// origin-form for the empty path ("/") and must preserve the query verbatim.
func TestProxyPlainHTTPUpstreamOriginForms(t *testing.T) {
	tests := []struct {
		name string
		get  string
		want string // request-line target the mock origin must see
	}{
		{name: "empty path becomes slash", get: "http://api.example", want: "/"},
		{name: "query preserved", get: "http://api.example/x?a=b+c&d=1", want: "/x?a=b+c&d=1"},
		{name: "double-slash path stays origin-form", get: "http://api.example//admin?x=1", want: "//admin?x=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, addr := mustListener(t)
			seen := make(chan string, 1)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
			CONNECTPHASE:
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break CONNECTPHASE
					}
				}
				c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				req, err := httpReadRequest(br)
				if err != nil {
					return
				}
				seen <- req.authority
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}()
			lg, _ := newTempLogger(t)
			p := newPolicyWithUpstream(t, "http://"+addr, lg)
			ts := httptest.NewServer(NewEgressProxy(p))
			defer ts.Close()
			client := &http.Client{Transport: &http.Transport{
				Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(ts.URL) },
			}}
			resp, err := client.Get(tt.get)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			select {
			case got := <-seen:
				if got != tt.want {
					t.Fatalf("origin saw request target %q, want %q", got, tt.want)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("mock origin never saw a forwarded request")
			}
		})
	}
}

// TestUpstreamRefusedConnectAudit pins the review requirement that an
// upstream refusal (here a CONNECT 403 with a body) is distinguishable from
// an ARTEX policy denial end to end: the error unwraps to ErrEgressUpstream
// (so the worker gets 502 / SOCKS 0x05, not the 403 / 0x02 deny shape), and
// the audit carries a dedicated upstream_refused decision with the
// upstream's status line and a bounded snippet of its body — with the
// configured upstream password never present.
func TestUpstreamRefusedConnectAudit(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if line == "\r\n" {
				break
			}
		}
		// Echo the supplied credential twice: once inside the 256-byte
		// summary (reaches the worker's 502 body unscrubbed today) and
		// once straddling the bound (a scrub after truncation leaves a
		// fragment in the audit detail).
		body := "blocked-by-policy " + "sup3rs3cret" + strings.Repeat("x", 174) + "sup3rs3cret" + strings.Repeat("y", 20)
		c.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body))
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://proxyuser:sup3rs3cret@"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("want refused error")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("error %v must unwrap to ErrEgressUpstream", err)
	}
	if got := egressErrorStatus(err); got != http.StatusBadGateway {
		t.Fatalf("worker status for upstream refusal = %d, want 502", got)
	}
	if got := socksReplyCode(err); got != 0x05 {
		t.Fatalf("socks reply for upstream refusal = 0x%02x, want 0x05", got)
	}
	lines := readAuditLines(t, *path)
	var refused []map[string]any
	for _, m := range lines {
		if m["decision"] == EgressDecisionUpstreamRefused {
			refused = append(refused, m)
		}
	}
	if len(refused) != 1 {
		t.Fatalf("audit decisions = %v, want exactly one %s", lines, EgressDecisionUpstreamRefused)
	}
	detail, _ := refused[0]["detail"].(string)
	if !strings.Contains(detail, "403") || !strings.Contains(detail, "blocked-by-policy") {
		t.Fatalf("detail %q must carry the status line and a body snippet", detail)
	}
	if strings.Contains(detail, "sup3") {
		t.Fatalf("detail leaks upstream credentials or a truncated fragment: %q", detail)
	}
	// The same Summary reaches the worker inside the error the handler
	// writes into the 502 body: scrubbing at the audit sink alone is not
	// enough; it must happen before the Summary is built at all.
	if strings.Contains(err.Error(), "sup3") {
		t.Fatalf("worker-visible refusal error leaks credentials: %q", err.Error())
	}
}

// An upstream dial killed by the client's own cancellation must audit as
// cancelled, not error: the target-health consumers treat error rows as
// target failures, and a worker that hung up says nothing about the
// target. Mirrors the direct-dial branch.
func TestUpstreamDialCancelledAuditsCancelled(t *testing.T) {
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://proxy.invalid:3128", lg)
	p.Dialer = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 3128},
			Err:  context.Canceled}
	}
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("want dial error")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("error %v must unwrap to ErrEgressUpstream", err)
	}
	lines := readAuditLines(t, *path)
	var cancelled, errored int
	for _, m := range lines {
		switch m["decision"] {
		case EgressDecisionCancelled:
			cancelled++
		case EgressDecisionError:
			errored++
		}
	}
	if cancelled != 1 || errored != 0 {
		t.Fatalf("audit decisions = %v, want exactly one %s and no error rows", lines, EgressDecisionCancelled)
	}
}

// A dial error to a hostname upstream carries the RESOLVED address, which
// maskUpstreamForms cannot know as a textual form of the configured URL.
// The worker must never see it: the shape (502) and the target it asked
// for, never the upstream's socket address.
func TestUpstreamDialErrorMasksResolvedAddress(t *testing.T) {
	lg, _ := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://proxy.invalid:3128", lg)
	p.Dialer = func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp",
			Addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.5"), Port: 3128},
			Err:  errors.New("connect: connection refused")}
	}
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("want dial error")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("error %v must unwrap to ErrEgressUpstream", err)
	}
	if strings.Contains(err.Error(), "10.0.0.5") {
		t.Fatalf("worker-visible error leaks the resolved upstream address: %q", err.Error())
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("worker-visible error must keep the transport reason: %q", err.Error())
	}
}

// TestUpstreamRefusedSocks5Reply covers the SOCKS5 upstream refusal: a REP
// other than 0x00 must classify as ErrEgressUpstream with an
// upstream_refused audit line naming the reply code.
func TestUpstreamRefusedSocks5Reply(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		b := make([]byte, 3)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		c.Write([]byte{0x05, 0x00})
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		n := 4 + 2
		if hdr[3] == 0x03 {
			n += int(hdr[4])
		} else if hdr[3] == 0x01 {
			n += 4
		} else {
			n += 16
		}
		if _, err := io.ReadFull(c, make([]byte, n-4)); err != nil {
			return
		}
		c.Write([]byte{0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "socks5://"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("want ErrEgressUpstream, got %v", err)
	}
	if got := socksReplyCode(err); got != 0x05 {
		t.Fatalf("socks reply = 0x%02x, want 0x05", got)
	}
	var found bool
	for _, m := range readAuditLines(t, *path) {
		if m["decision"] == EgressDecisionUpstreamRefused {
			d, _ := m["detail"].(string)
			if strings.Contains(d, "0x02") {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("no upstream_refused audit line carrying the REP code")
	}
}

// TestUpstreamRefusalTextStaysOutOfWorkerError: a corporate proxy can name
// itself in its refusal page (CWE-209). The audit keeps the bounded,
// credential-scrubbed detail for the operator; the worker-visible error is
// a fixed message with no peer text, while the 502 / SOCKS 0x05 shape is
// preserved.
func TestUpstreamRefusalTextStaysOutOfWorkerError(t *testing.T) {
	ln, addr := mustListener(t)
	const marker = "refusal-page-marker-7331"
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := httpReadRequest(br); err != nil {
			return
		}
		body := "blocked by corp-proxy.internal " + marker
		fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("a refusal must fail the dial")
	}
	if !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("want ErrEgressUpstream shape, got %v", err)
	}
	if got := socksReplyCode(err); got != 0x05 {
		t.Fatalf("socks reply = 0x%02x, want 0x05", got)
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "corp-proxy.internal") {
		t.Fatalf("worker-visible error carries the upstream's refusal text: %v", err)
	}
	var found bool
	for _, m := range readAuditLines(t, *path) {
		if m["decision"] == EgressDecisionUpstreamRefused {
			if d, _ := m["detail"].(string); strings.Contains(d, marker) {
				found = true
			}
		}
	}
	if !found {
		t.Fatal("the audit line lost the refusal detail the operator needs")
	}
}

// TestUpstreamCONNECTHeaderFlood pins review blocker 4: an upstream that
// answers CONNECT with a 200 status line and then an endless flood with no
// line ending must fail the dial under a bounded header budget, promptly and
// without buffering unboundedly. The 3s dial context is longer than the
// budget check needs and far shorter than an unbounded read's deadline.
func TestUpstreamCONNECTHeaderFlood(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := httpReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		c.Write([]byte("HTTP/1.1 200 OK\r\n"))
		c.Write([]byte(strings.Repeat("X", 64*1024))) // no CRLF, ever
		time.Sleep(6 * time.Second)                   // keep the flood stream open
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	p := newPolicyWithUpstream(t, "http://"+addr, nil)
	_, _, err := p.DialPinned(ctx, "api.example", 443, "https")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("want bounded header error, got nil")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("header budget did not fail the dial promptly (%v): %v", elapsed, err)
	}
}

// TestUpstreamSocks5TruncatedBND pins review blocker 4: a server that stops
// mid BOUND.ADDR must surface the truncated read as a dial error, not hand
// back a stream with a hole in it.
func TestUpstreamSocks5TruncatedBND(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3) // VER NMETHODS METHOD
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		c.Write([]byte{0x05, 0x00})
		r := make([]byte, 10) // CONNECT IPv4 form: VER CMD RSV ATYP + 4 + 2
		if _, err := io.ReadFull(br, r); err != nil {
			return
		}
		c.Write([]byte{0x05, 0x00, 0x00, 0x01, 1, 2, 3}) // BND.IPv4: 3 of 6 bytes
	}()
	p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 8080, "http")
	if err == nil || !strings.Contains(err.Error(), "bound address") {
		t.Fatalf("want truncated BND error, got %v", err)
	}
}

// TestProxyConnectAuditCarriesUpstream drives the real CONNECT handler over a
// tunnel-carrying upstream and asserts the audit line: decision=allow,
// protocol=https-connect, upstream label present and credential-free, and the
// scope fields still name the ORIGINAL host and pinned IP.
func TestProxyConnectAuditCarriesUpstream(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := httpReadRequest(br); err != nil {
			return
		}
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		_, _ = io.Copy(c, br)
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://usr:pw@"+addr, lg)
	ts := httptest.NewServer(NewEgressProxy(p))
	defer ts.Close()

	cc, err := net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = cc.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(cc, "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(cc)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, " 200 ") {
		t.Fatalf("CONNECT status = %q, %v", status, err)
	}
	for {
		l, err := br.ReadString('\n')
		if err != nil || l == "\r\n" || l == "\n" {
			break
		}
	}
	if _, err := cc.Write([]byte("PING")); err != nil {
		t.Fatal(err)
	}
	pong := make([]byte, 4)
	if _, err := io.ReadFull(br, pong); err != nil || string(pong) != "PING" {
		t.Fatalf("echo = %q, %v", pong, err)
	}
	cc.Close()

	var lines []map[string]any
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); {
		lines = readAuditLines(t, *path)
		if len(lines) >= 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if len(lines) != 1 {
		t.Fatalf("audit lines = %d, want 1", len(lines))
	}
	m := lines[0]
	if m["decision"] != "allow" || m["upstream"] != "http://"+addr || m["protocol"] != "https-connect" {
		t.Fatalf("audit = %v", m)
	}
	if m["host"] != "api.example" || m["resolved_ip"] != "93.184.216.34" {
		t.Fatalf("audit scope fields wrong: %v", m)
	}
	if _, leaked := m["upstream"].(string); leaked && strings.Contains(m["upstream"].(string), "usr") {
		t.Fatalf("credentials leaked into audit: %v", m["upstream"])
	}
}

func TestUpstreamHTTPConnectAuthFailure(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		if _, err := httpReadRequest(bufio.NewReader(c)); err != nil {
			return
		}
		c.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://bad:creds@"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !errors.Is(err, ErrEgressUpstream) {
		t.Fatalf("want an upstream refusal, got %v", err)
	}
	// The status code rides the audit detail; the worker-visible error is
	// the fixed refusal message and carries no peer text.
	if strings.Contains(err.Error(), "407") {
		t.Fatalf("worker-visible error carries peer text: %v", err)
	}
	var found407 bool
	for _, line := range readAuditLines(t, *path) {
		if line["decision"] == EgressDecisionUpstreamRefused {
			if d, _ := line["detail"].(string); strings.Contains(d, "407") {
				found407 = true
			}
		}
	}
	if !found407 {
		t.Fatal("no upstream_refused audit line carrying the 407")
	}
}

// TestUpstreamHTTPPreervedFirstBytes proves no tunnel bytes are lost when the
// proxy sends data immediately after the 200 response (the bufio.Reader the
// handshake used may have pulled them already).
func TestUpstreamHTTPPreservedFirstBytes(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := httpReadRequest(br); err != nil {
			return
		}
		// 200 framing plus tunnel bytes in one burst: the "\r\n\r\n" ends the
		// handshake and "AB" belongs to the tunnel. A single Write makes it
		// likely the handshake reader buffers "AB" too.
		c.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\nAB"))
		_, _ = io.Copy(c, br)
	}()
	p := newPolicyWithUpstream(t, "http://"+addr, nil)
	conn, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	pre := make([]byte, 2)
	if _, err := io.ReadFull(conn, pre); err != nil || string(pre) != "AB" {
		t.Fatalf("first tunnel bytes = %q, %v; want AB", pre, err)
	}
	if _, err := conn.Write([]byte("PING")); err != nil {
		t.Fatal(err)
	}
	rest := make([]byte, 4)
	if _, err := io.ReadFull(conn, rest); err != nil || string(rest) != "PING" {
		t.Fatalf("echo = %q, %v", rest, err)
	}
}

// --- SOCKS5 upstream ----------------------------------------------------------

type socksReq struct {
	greetNMethods byte
	methods       []byte
	atyp          byte
	hostport      string
	user, pass    string // only when method 0x02 negotiated
}

// fakeSocks5 negotiates per wants (nil = accept anything), then echoes.
func fakeSocks5(t *testing.T, method byte, cred [2]string) (net.Listener, string, func() *socksReq) {
	t.Helper()
	ln, addr := mustListener(t)
	got := &socksReq{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		h := make([]byte, 2)
		if _, err := io.ReadFull(br, h); err != nil || h[0] != 0x05 {
			return
		}
		got.greetNMethods = h[1]
		got.methods = make([]byte, h[1])
		if _, err := io.ReadFull(br, got.methods); err != nil {
			return
		}
		if method == 0x02 {
			c.Write([]byte{0x05, 0x02})
			a := make([]byte, 2)
			if _, err := io.ReadFull(br, a); err != nil || a[0] != 0x01 {
				return
			}
			ul := int(a[1])
			ub := make([]byte, ul)
			if _, err := io.ReadFull(br, ub); err != nil {
				return
			}
			pb := make([]byte, 1)
			if _, err := io.ReadFull(br, pb); err != nil {
				return
			}
			pwb := make([]byte, int(pb[0]))
			if _, err := io.ReadFull(br, pwb); err != nil {
				return
			}
			got.user, got.pass = string(ub), string(pwb)
			if got.user != cred[0] || got.pass != cred[1] {
				c.Write([]byte{0x01, 0x01})
				return
			}
			c.Write([]byte{0x01, 0x00})
		} else {
			c.Write([]byte{0x05, method})
		}
		// CONNECT request: VER CMD RSV ATYP (4 fixed bytes, then payload)
		r := make([]byte, 4)
		if _, err := io.ReadFull(br, r); err != nil || r[0] != 0x05 || r[1] != 0x01 {
			return
		}
		got.atyp = r[3]
		switch r[3] {
		case 0x01:
			ib := make([]byte, 6) // 4-byte IP + 2-byte port
			io.ReadFull(br, ib)
			got.hostport = net.JoinHostPort(netip.AddrFrom4([4]byte{ib[0], ib[1], ib[2], ib[3]}).String(), fmt.Sprint(int(ib[4])<<8|int(ib[5])))
		case 0x03:
			hl := make([]byte, 1)
			io.ReadFull(br, hl)
			hb := make([]byte, int(hl[0])+2)
			io.ReadFull(br, hb)
			got.hostport = string(hb[:len(hb)-2])
		case 0x04:
			ib := make([]byte, 18)
			io.ReadFull(br, ib)
			got.hostport = fmt.Sprint(netip.AddrFrom16([16]byte(ib[:16])))
		}
		// Bound address reply: ATYP domain "proxy.local" + port 9 (exercises
		// the bound-address drain on our side, not just the 7-byte trivial).
		c.Write([]byte{0x05, 0x00, 0x00, 0x03, 0x0B, 'p', 'r', 'o', 'x', 'y', '.', 'l', 'o', 'c', 'a', 'l', 0x00, 0x09})
		_, _ = io.Copy(c, br)
	}()
	return ln, addr, func() *socksReq { <-done; return got }
}

func TestUpstreamSocks5NoAuth(t *testing.T) {
	_, addr, wait := fakeSocks5(t, 0x00, [2]string{})
	p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
	conn, _, err := p.DialPinned(context.Background(), "api.example", 8080, "http")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	tunnelRoundTrip(t, conn)
	conn.Close()
	got := wait()
	if got.greetNMethods != 1 || got.methods[0] != 0x00 {
		t.Fatalf("greeting = %v %v", got.greetNMethods, got.methods)
	}
	if got.atyp != 0x01 || got.hostport != "93.184.216.34:8080" {
		t.Fatalf("connect = atyp %d target %q; want pinned IP form 93.184.216.34:8080", got.atyp, got.hostport)
	}
}

func TestUpstreamSocks5Auth(t *testing.T) {
	_, addr, wait := fakeSocks5(t, 0x02, [2]string{"susr", "spw"})
	p := newPolicyWithUpstream(t, "socks5://susr:spw@"+addr, nil)
	conn, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	tunnelRoundTrip(t, conn)
	conn.Close()
	got := wait()
	if got.greetNMethods != 1 || got.methods[0] != 0x02 {
		t.Fatalf("greeting must offer only 0x02, got %v %v", got.methods, got.greetNMethods)
	}
	if got.user != "susr" || got.pass != "spw" {
		t.Fatalf("auth = %q/%q", got.user, got.pass)
	}
}

func TestUpstreamSocks5WrongCredentials(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3) // VER, NMETHODS, METHOD
		io.ReadFull(br, h)
		c.Write([]byte{0x05, 0x02})
		a := make([]byte, 2) // VER, ULEN
		io.ReadFull(br, a)
		ub := make([]byte, int(a[1]))
		io.ReadFull(br, ub)
		pb := make([]byte, 1)
		io.ReadFull(br, pb)
		pwb := make([]byte, int(pb[0]))
		io.ReadFull(br, pwb)
		c.Write([]byte{0x01, 0x01}) // auth failure
	}()
	p := newPolicyWithUpstream(t, "socks5://u:x@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("want auth refused error, got %v", err)
	}
}

// TestUpstreamSocks5RejectsUnauthSelection: we offered ONLY 0x02 (we have
// credentials); a server selecting 0x00 must never carry our flow onward
// uncredentialed.
func TestUpstreamSocks5RejectsUnauthSelection(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		io.ReadFull(br, h)
		c.Write([]byte{0x05, 0x00}) // noncompliant: picks NO AUTH
		io.Copy(io.Discard, br)
	}()
	p := newPolicyWithUpstream(t, "socks5://u:p@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !strings.Contains(err.Error(), "unexpected auth method") {
		t.Fatalf("want unexpected-auth error, got %v", err)
	}
}

// TestUpstreamSocks5BadCredentialShape: an RFC-1929-invalid credential shape
// (empty username) that Settings can hold must fail the DIAL cleanly, not the
// process.
func TestUpstreamSocks5BadCredentialShape(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		io.ReadFull(br, h)
		c.Write([]byte{0x05, 0x02}) // negotiate auth; client must then bail
		io.Copy(io.Discard, br)
	}()
	p := newPolicyWithUpstream(t, "socks5://:pw@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !strings.Contains(err.Error(), "1-255") {
		t.Fatalf("want credential-shape dial error, got %v", err)
	}
}

// --- decision-before-transport invariants ------------------------------------

func TestUpstreamDenyNeverDials(t *testing.T) {
	ln, addr := mustListener(t)
	conns := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- struct{}{}
			c.Close()
		}
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://"+addr, lg)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, _, err := p.DialPinned(ctx, "blocked.example", 443, "https"); err == nil {
		t.Fatal("want deny for blocked.example")
	}
	select {
	case <-conns:
		t.Fatal("denied target dialed the upstream")
	case <-time.After(200 * time.Millisecond):
	}
	lines := readAuditLines(t, *path)
	if len(lines) != 1 || lines[0]["decision"] != "deny" {
		t.Fatalf("audit = %v", lines)
	}
}

func TestUpstreamFailureAuditedAsError(t *testing.T) {
	// Nothing listens on the port we point at -> connection refused.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "http://"+addr, lg)
	_, _, err = p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("want refused error")
	}
	lines := readAuditLines(t, *path)
	if len(lines) != 1 {
		t.Fatalf("audit lines = %d", len(lines))
	}
	m := lines[0]
	if m["decision"] != "error" || m["upstream"] != "http://"+addr || m["resolved_ip"] != "93.184.216.34" {
		t.Fatalf("audit = %v; want error row naming upstream and pinned ip", m)
	}
}

// --- fingerprint hot-recreation ------------------------------------------------

func TestScopeFingerprintTracksUpstream(t *testing.T) {
	base := scopeFingerprint([]string{"a.example"}, nil, nil, "")
	same := scopeFingerprint([]string{"a.example"}, nil, nil, "  ")
	changed := scopeFingerprint([]string{"a.example"}, nil, nil, "http://proxy:3128")
	if base != same {
		t.Fatal("blank upstream must normalize to direct")
	}
	if base == changed {
		t.Fatal("upstream change must alter the fingerprint")
	}
	// Review blocker 5: the fingerprint is kept and compared; it must not
	// retain the raw URL, and a credential change must still alter it.
	fp := scopeFingerprint([]string{"a.example"}, nil, nil, "http://usr:sup3rs3cr3t@proxy:3128")
	if strings.Contains(fp, "sup3rs3cr3t") {
		t.Fatalf("fingerprint must not retain the raw password: %q", fp)
	}
	other := scopeFingerprint([]string{"a.example"}, nil, nil, "http://usr:s3cr3t@proxy:3128")
	if fp == other || base == other {
		t.Fatal("credential change must alter the fingerprint")
	}
}

// --- redaction helper (review blocker 1 sink) --------------------------------

func TestRedactProxyURL(t *testing.T) {
	tests := []struct{ name, raw, want string }{
		{name: "empty stays empty", raw: "", want: ""},
		{name: "no userinfo unchanged", raw: "http://proxy.corp:3128", want: "http://proxy.corp:3128"},
		{name: "username only kept", raw: "http://usr@proxy.corp:3128", want: "http://usr@proxy.corp:3128"},
		// Parse failures cannot use url.URL, the textual path must still
		// strip the userinfo span.
		{name: "parse failure strips userinfo", raw: "http://usr:pw@exa mple.com:3128", want: "http://[REDACTED]@exa mple.com:3128"},
		{name: "no scheme passthrough", raw: "proxy.corp:3128", want: "proxy.corp:3128"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := redactProxyURL(tt.raw); got != tt.want {
				t.Fatalf("redactProxyURL(%q) = %q, want %q", tt.raw, got, tt.want)
			}
		})
	}
	// The masked-password form is asserted structurally (username kept,
	// password gone, host intact) so it does not depend on the placeholder
	// literal.
	t.Run("password replaced, username and host kept", func(t *testing.T) {
		got := redactProxyURL("http://usr:pw@proxy.corp:3128")
		if !strings.HasPrefix(got, "http://usr:") || !strings.HasSuffix(got, "@proxy.corp:3128") || strings.Contains(got, ":pw@") {
			t.Fatalf("redact = %q; want the password replaced, username and host intact", got)
		}
		if got == "http://usr@proxy.corp:3128" {
			t.Fatal("redact must keep a placeholder for the password, not drop the separator")
		}
	})
}

// --- CONNECT response shapes (reviewer-requested depth) ----------------------

// TestUpstreamCONNECTResponseShapes covers the response-head variants the
// original suite left at happy-path: extra headers, malformed status,
// refused codes, and a head that never terminates (EOF inside headers).
// The success case doubles as a carry-over proof: bytes after the blank
// line must reach the tunnel intact.
func TestUpstreamCONNECTResponseShapes(t *testing.T) {
	tests := []struct {
		name     string
		resp     string // bytes the fake upstream writes after CONNECT
		wantErr  string // "" = expect success + "AB" carry-over
		keepOpen bool   // fake never closes: refusal must come fast anyway
	}{
		{name: "headers before blank line", resp: "HTTP/1.1 200 OK\r\nProxy-Connection: keep-alive\r\nX-Proxy: corp\r\n\r\nAB", wantErr: ""},
		{name: "malformed status line", resp: "we are good\r\n\r\n", wantErr: "malformed status line"},
		{name: "refused 502", resp: "HTTP/1.1 502 Bad Gateway\r\n\r\n", wantErr: "refused"},
		{name: "head without blank line EOFs", resp: "HTTP/1.1 200 OK\r\nX: y\r\n", wantErr: "headers"},
		{name: "refused with head sent and connection kept open", resp: "HTTP/1.1 403 Forbidden\r\nContent-Length: 5\r\n\r\nnope", wantErr: "refused", keepOpen: true},
		{name: "signed status code is malformed framing", resp: "HTTP/1.1 +200 OK\r\n\r\nAB", wantErr: "malformed status line"},
		{name: "zero-padded status is malformed framing", resp: "HTTP/1.1 0200 OK\r\n\r\nAB", wantErr: "malformed status line"},
		{name: "nonnumeric status is not a refusal", resp: "HTTP/1.1 xyz OK\r\n\r\n", wantErr: "malformed status line"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, addr := mustListener(t)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := httpReadRequest(br); err != nil {
					return
				}
				c.Write([]byte(tt.resp))
				if tt.keepOpen {
					// Deliberately never close: the refusal classification
					// must come from the snippet read's sub-deadline, not
					// the 15s handshake deadline.
					_, _ = io.Copy(c, br)
					return
				}
			}()
			start := time.Now()
			p := newPolicyWithUpstream(t, "http://"+addr, nil)
			conn, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				pre := make([]byte, 2)
				if _, err := io.ReadFull(conn, pre); err != nil || string(pre) != "AB" {
					t.Fatalf("carry bytes = %q, %v; want AB", pre, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want %q error, got %v", tt.wantErr, err)
			}
			if elapsed := time.Since(start); elapsed > 4*time.Second {
				t.Fatalf("error path took %v: refusal/EOF classification must not wait out the 15s handshake deadline", elapsed)
			}
		})
	}
}

// TestUpstreamSocks5BNDShapes: the bound-address field must drain per ATYP
// (IPv6 variant) and reject unknown ATYPs outright.
func TestUpstreamSocks5BNDShapes(t *testing.T) {
	tests := []struct {
		name    string
		atyp    byte
		bnd     []byte
		wantErr string
	}{
		{name: "IPv6 bound addr drained", atyp: 0x04, bnd: make([]byte, 16+2), wantErr: ""},
		{name: "unknown ATYP refused", atyp: 0x05, bnd: []byte{0, 0}, wantErr: "unknown ATYP"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ln, addr := mustListener(t)
			go func() {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				br := bufio.NewReader(c)
				h := make([]byte, 3)
				if _, err := io.ReadFull(br, h); err != nil {
					return
				}
				c.Write([]byte{0x05, 0x00})
				r := make([]byte, 10)
				if _, err := io.ReadFull(br, r); err != nil {
					return
				}
				c.Write(append([]byte{0x05, 0x00, 0x00, tt.atyp}, tt.bnd...))
				_, _ = io.Copy(c, br)
			}()
			p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
			conn, _, err := p.DialPinned(context.Background(), "api.example", 8080, "http")
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("dial: %v", err)
				}
				tunnelRoundTrip(t, conn)
				conn.Close()
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("want %q error, got %v", tt.wantErr, err)
			}
		})
	}
}

// TestUpstreamSocks5AuthWrongVersionIsFraming: an auth reply carrying the
// wrong version is a framing failure, not the upstream's decision. Only a
// well-formed refusal (version 0x01, non-zero status) classifies as
// upstream_refused.
func TestUpstreamSocks5AuthWrongVersionIsFraming(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		a := make([]byte, 2)
		if _, err := io.ReadFull(br, a); err != nil {
			return
		}
		if _, err := io.ReadFull(br, make([]byte, int(a[1]))); err != nil {
			return
		}
		pb := make([]byte, 1)
		if _, err := io.ReadFull(br, pb); err != nil {
			return
		}
		if _, err := io.ReadFull(br, make([]byte, int(pb[0]))); err != nil {
			return
		}
		// Version 0x05, status 0x00: framing failure, not an auth refusal.
		_, _ = c.Write([]byte{0x05, 0x00})
	}()
	lg, path := newTempLogger(t)
	p := newPolicyWithUpstream(t, "socks5://u:***@"+addr, lg)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("a wrong-version auth reply must fail the dial")
	}
	// Classification is observable in the audit: a refusal writes an
	// upstream_refused line; a framing failure must not write one.
	for _, line := range readAuditLines(t, *path) {
		if line["decision"] == EgressDecisionUpstreamRefused {
			t.Fatalf("wrong-version auth reply classified as a refusal: %v", line)
		}
	}
}

// TestUpstreamSocks5TruncatedRefusalIsFraming: a CONNECT reply that ends
// after its four-byte prefix never completed the RFC 1928 framing. It is
// a transport failure, not a well-formed refusal; the bound address is
// consumed before REP is classified.
func TestUpstreamSocks5TruncatedRefusalIsFraming(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		r := make([]byte, 10)
		if _, err := io.ReadFull(br, r); err != nil {
			return
		}
		// REP=0x02 with the connection closed right after the prefix:
		// no bound address, no complete reply.
		_, _ = c.Write([]byte{0x05, 0x02, 0x00, 0x01})
	}()
	p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 8080, "http")
	if err == nil {
		t.Fatal("a truncated reply must fail the dial")
	}
	var ref *UpstreamRefused
	if errors.As(err, &ref) {
		t.Fatalf("truncated reply classified as a refusal: %v", err)
	}
	if !strings.Contains(err.Error(), "bound address") {
		t.Fatalf("want the framing failure, got %v", err)
	}
}

// TestUpstreamSocks5NoAuthSelectionRejected: we offered ONLY 0x00 (no
// credentials); a server selecting 0x02 expects an auth frame we never
// send. The dial must fail on the method mismatch instead of stalling
// into the handshake deadline.
func TestUpstreamSocks5NoAuthSelectionRejected(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02}) // demands auth we never offered
		_, _ = io.Copy(io.Discard, br)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
	start := time.Now()
	_, _, err := p.DialPinned(ctx, "api.example", 8080, "http")
	if err == nil || !strings.Contains(err.Error(), "unexpected auth method") {
		t.Fatalf("want the method-mismatch failure, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("method mismatch took %v: the dial must fail on the greeting, not the deadline", elapsed)
	}
}

// TestUpstreamRefusalSnippetHonorsDialDeadline: the refusal-details read
// must not extend past the dial deadline: it takes the earlier of the
// two, never a fresh window. A peer that sends the refusal head and then
// stays silent is cut off at the dial deadline even with the connection
// kept open.
func TestUpstreamRefusalSnippetHonorsDialDeadline(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		if _, err := httpReadRequest(br); err != nil {
			return
		}
		_, _ = c.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		_, _ = io.Copy(io.Discard, br) // keep the connection open, send nothing more
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	p := newPolicyWithUpstream(t, "http://"+addr, nil)
	start := time.Now()
	_, _, err := p.DialPinned(ctx, "api.example", 443, "https")
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("want the refusal, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > 1500*time.Millisecond {
		t.Fatalf("refusal handling took %v: the details read must not outlive the 500ms dial deadline", elapsed)
	}
}

// TestUpstreamHandshakeHonorsCancellation: with no context deadline, a
// cancelled request must interrupt the handshake instead of waiting out
// the fallback window; a late tunnel must never reach a cancelled
// request.
func TestUpstreamHandshakeHonorsCancellation(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_, _ = io.Copy(io.Discard, br) // swallow the greeting, never answer
	}()
	ctx, cancel := context.WithCancel(context.Background())
	p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, err := p.DialPinned(ctx, "api.example", 8080, "http")
	if err == nil {
		t.Fatal("a cancelled handshake must fail the dial")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("cancellation took %v: the handshake must not wait out the fallback window", elapsed)
	}
}

// TestUpstreamTLSHandshakeHonorsCancellation: the https:// branch wraps
// the raw conn in a TLS client and reassigns c, so the cancellation hook
// owns the raw connection in its own variable: its deadline interrupts
// the TLS I/O too. The silent peer never answers the ClientHello, so
// without the hook the handshake would stall to the fallback window.
func TestUpstreamTLSHandshakeHonorsCancellation(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		_, _ = io.Copy(io.Discard, br) // swallow the ClientHello, never answer
	}()
	ctx, cancel := context.WithCancel(context.Background())
	p := newPolicyWithUpstream(t, "https://"+addr, nil)
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, _, err := p.DialPinned(ctx, "api.example", 8080, "http")
	if err == nil {
		t.Fatal("a cancelled TLS handshake must fail the dial")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("cancellation took %v: the TLS handshake must not wait out the fallback window", elapsed)
	}
}

// TestUpstreamTunnelSurvivesPostHandshakeCancellation: the cancellation
// hook must be disarmed before the tunnel is handed over; a cancellation
// after a successful handshake must not touch the relayed connection.
func TestUpstreamTunnelSurvivesPostHandshakeCancellation(t *testing.T) {
	ln, addr := mustListener(t)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		h := make([]byte, 3)
		if _, err := io.ReadFull(br, h); err != nil {
			return
		}
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		r := make([]byte, 10)
		if _, err := io.ReadFull(br, r); err != nil {
			return
		}
		// Reply: VER REP RSV ATYP=IPv4, BND.ADDR and BND.PORT zeroed.
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		_, _ = io.Copy(c, br) // echo whatever the tunnel carries
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := newPolicyWithUpstream(t, "socks5://"+addr, nil)
	conn, _, err := p.DialPinned(ctx, "api.example", 8080, "http")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	cancel() // after success: the hook must already be disarmed
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("tunnel write after cancellation: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("tunnel read after cancellation: %q %v", buf, err)
	}
	_ = conn.Close()
}

// --- tunnel conn semantics ----------------------------------------------------

// plainConn strips the CloseWrite capability from a conn (net.Pipe gained its
// own; the TLS case that motivated the fallback has none either).
type plainConn struct{ net.Conn }

func TestBufferedConnCloseWrite(t *testing.T) {
	t.Run("delegates on TCP", func(t *testing.T) {
		ln, addr := mustListener(t)
		done := make(chan error, 1)
		go func() {
			peer, err := ln.Accept()
			if err != nil {
				done <- err
				return
			}
			defer peer.Close()
			_, err = io.ReadAll(peer) // EOF only after our CloseWrite
			done <- err
		}()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		bc := &upstreamBufferedConn{Conn: c}
		if _, err := bc.Write([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		if err := bc.CloseWrite(); err != nil {
			t.Fatalf("CloseWrite: %v", err)
		}
		if err := <-done; err != nil {
			t.Fatalf("peer read after CloseWrite: %v", err)
		}
		c.Close()
	})
	t.Run("falls back to Close without CloseWrite", func(t *testing.T) {
		p1, p2 := net.Pipe()
		defer p2.Close()
		bc := &upstreamBufferedConn{Conn: plainConn{p1}}
		if err := bc.CloseWrite(); err != nil {
			t.Fatalf("fallback CloseWrite: %v", err)
		}
		if _, err := p2.Read(make([]byte, 1)); err == nil {
			t.Fatal("peer must see the close")
		}
	})
}

// TestProxyPlainHTTPDirectOriginForm guards blocker 3 in the other
// direction: with no upstream configured, the direct path must keep
// forwarding origin-form exactly as before — the tunnel rewrite must not
// leak into it.
func TestProxyPlainHTTPDirectOriginForm(t *testing.T) {
	ln, addr := mustListener(t)
	seen := make(chan [2]string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		req, err := httpReadRequest(bufio.NewReader(c))
		if err != nil {
			return
		}
		seen <- [2]string{req.authority, req.header.Get("Host")}
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
	}()
	lg, _ := newTempLogger(t)
	p, err := NewEgressPolicy("direct-form", []string{"api.example"}, nil, lg)
	if err != nil {
		t.Fatal(err)
	}
	p.Resolver = testResolver()
	p.Dialer = func(context.Context, string, string) (net.Conn, error) { return net.Dial("tcp", addr) }
	ts := httptest.NewServer(NewEgressProxy(p))
	defer ts.Close()
	client := &http.Client{Transport: &http.Transport{
		Proxy: func(*http.Request) (*url.URL, error) { return url.Parse(ts.URL) },
	}}
	resp, err := client.Get("http://api.example/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
	select {
	case got := <-seen:
		if got[0] != "/x" || got[1] != "api.example" {
			t.Fatalf("origin saw %v, want [/x api.example]", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("origin never saw a forwarded request")
	}
}

// --- ExecRequest entry validation (review blocker 5) -------------------------

// TestValidateExecRequestEgressUpstream: the new wire field must be checked
// at the entry validator with the same rigor as its sibling fields (NUL,
// size, parseability), and the rejection must be a 400-class error.
func TestValidateExecRequestEgressUpstream(t *testing.T) {
	tests := []struct {
		name     string
		upstream string
		wantErr  bool
	}{
		{name: "empty direct ok", upstream: ""},
		{name: "valid with creds ok", upstream: "http://u:pw@proxy.corp:3128"},
		{name: "valid socks5 ok", upstream: "socks5://proxy.corp:1080"},
		{name: "NUL rejected", upstream: "http://proxy\x00corp:3128", wantErr: true},
		{name: "oversize rejected", upstream: "http://" + strings.Repeat("a", MaxUpstreamURLBytes), wantErr: true},
		{name: "unparseable rejected", upstream: "proxy.corp:3128", wantErr: true},
		{name: "bad scheme rejected", upstream: "socks4://proxy.corp:1080", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &ExecRequest{Argv: []string{"sh"}, EgressUpstream: tt.upstream}
			err := ValidateExecRequest(req)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("want validation error for %q", tt.upstream)
				}
				if !errors.Is(err, ErrBadRequest) {
					t.Fatalf("want ErrBadRequest, got %v", err)
				}
			} else if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

// TestUpstreamHTTPSVerifiesCertificate pins the documented trust contract:
// the sandbox verifies an https:// upstream's certificate (unlike the
// panel's recording proxy today — the asymmetry docs/SANDBOX.md warns
// about). Self-signed must fail; with the CA in the trust store it must
// succeed. Anyone "aligning" the sandbox with InsecureSkipVerify breaks
// the first half.
func TestUpstreamHTTPSVerifiesCertificate(t *testing.T) {
	// Throwaway CA and a leaf valid for 127.0.0.1 (IP SAN: the dialer
	// sends no SNI for literal upstreams and crypto/tls verifies IP SANs).
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:               pkix.Name{CommonName: "artex-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(2),
		NotBefore:   now.Add(-time.Hour),
		NotAfter:    now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsConf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil || line == "\r\n" {
						break
					}
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			}()
		}
	}()
	addr := ln.Addr().String()
	p := newPolicyWithUpstream(t, "https://"+addr, nil)
	_, _, err = p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil {
		t.Fatal("a self-signed https upstream was accepted: certificate verification must stay enabled")
	}
	if !strings.Contains(err.Error(), "x509") {
		t.Fatalf("want an x509 verification failure, got %v", err)
	}
	// Same upstream, CA in the trust store: the handshake and the CONNECT
	// 200 must pass. crypto/x509 caches the system pool at first use, so
	// the trusted half runs in a fresh test process whose SSL_CERT_FILE
	// points at the CA this test just wrote. In the product the CA goes
	// into the egress image, as the docs state.
	caPath := filepath.Join(t.TempDir(), "upstream-ca.pem")
	pemBlock := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	if err := os.WriteFile(caPath, pemBlock, 0o600); err != nil {
		t.Fatal(err)
	}
	helper := exec.Command(os.Args[0], "-test.run=TestHelperUpstreamHTTPSWithTrustedCA", "-test.v")
	helper.Env = append(os.Environ(), "ARTEX_TEST_HELPER=1", "SSL_CERT_FILE="+caPath)
	out, err := helper.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "TRUSTED-OK") {
		t.Fatalf("trusted-CA helper run failed: %v\n%s", err, out)
	}
}

// TestHelperUpstreamHTTPSWithTrustedCA runs in a subprocess (see the
// parent): the pool there includes the CA in SSL_CERT_FILE from process
// start, so the same self-signed-CA upstream must dial successfully.
func TestHelperUpstreamHTTPSWithTrustedCA(t *testing.T) {
	if os.Getenv("ARTEX_TEST_HELPER") == "" {
		t.Skip("helper run under TestUpstreamHTTPSVerifiesCertificate only")
	}
	// Regenerate a CA/leaf pair for the serve side; the trust store points
	// at SSL_CERT_FILE, so this run's CA is the trusted one.
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(11),
		Subject:               pkix.Name{CommonName: "artex-test-ca-2"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("SSL_CERT_FILE"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{SerialNumber: big.NewInt(12), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsConf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
	}()
	p := newPolicyWithUpstream(t, "https://"+ln.Addr().String(), nil)
	conn, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err != nil {
		fmt.Printf("TRUSTED-FAIL %v\n", err)
		t.Fatal(err)
	}
	_ = conn.Close()
	fmt.Println("TRUSTED-OK")
}
