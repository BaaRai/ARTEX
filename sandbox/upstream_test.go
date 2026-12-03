package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// --- ParseUpstreamProxy -----------------------------------------------------

func TestParseUpstreamProxy(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		wantNil bool
		wantErr bool
		want    string // expected UpstreamLabel, "" = don't check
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
		// The forwarded request must keep the ORIGINAL name (absolute-form
		// URI), proving the pin applies to the tunnel, not HTTP semantics.
		if req.method != "GET" || req.authority != "http://api.example/x" || req.header.Get("Host") != "api.example" {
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
	p := newPolicyWithUpstream(t, "http://bad:creds@"+addr, nil)
	_, _, err := p.DialPinned(context.Background(), "api.example", 443, "https")
	if err == nil || !strings.Contains(err.Error(), "407") {
		t.Fatalf("want 407 error, got %v", err)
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
	base := scopeFingerprint([]string{"a.example"}, nil, "")
	same := scopeFingerprint([]string{"a.example"}, nil, "  ")
	changed := scopeFingerprint([]string{"a.example"}, nil, "http://proxy:3128")
	if base != same {
		t.Fatal("blank upstream must normalize to direct")
	}
	if base == changed {
		t.Fatal("upstream change must alter the fingerprint")
	}
}
