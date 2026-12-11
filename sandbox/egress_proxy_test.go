package sandbox

import (
	"bytes"
	"context"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestEgressProxyForSandboxMapsLoopbackToGateway(t *testing.T) {
	cases := []struct {
		name, raw, gatewayHost, want string
	}{
		{"empty stays empty", "", "gw", ""},
		{"blank normalizes to empty", "   ", "gw", ""},
		{"no gateway host leaves it alone", "socks5://127.0.0.1:9050", "", "socks5://127.0.0.1:9050"},
		{"ipv4 loopback", "socks5://127.0.0.1:9050", "gw", "socks5://gw:9050"},
		{"ipv6 loopback", "socks5://[::1]:9050", "gw", "socks5://gw:9050"},
		{"localhost", "http://localhost:3128", "gw", "http://gw:3128"},
		{"loopback without port", "socks5://127.0.0.1", "gw", "socks5://gw"},
		{"credentials survive", "http://u:p@127.0.0.1:3128", "gw", "http://u:p@gw:3128"},
		{"remote host untouched", "socks5://proxy.example:9050", "gw", "socks5://proxy.example:9050"},
		{"private host untouched", "socks5://192.168.1.5:9050", "gw", "socks5://192.168.1.5:9050"},
		{"unparsable passed through", "not a url", "gw", "not a url"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := EgressProxyForSandbox(c.raw, c.gatewayHost); got != c.want {
				t.Fatalf("EgressProxyForSandbox(%q, %q) = %q, want %q", c.raw, c.gatewayHost, got, c.want)
			}
		})
	}
}

// socks5Server is a minimal SOCKS5 responder that records the CONNECT target it
// was asked for and then closes. With torLike set it imitates Tor's default
// SocksPort: IsolateSOCKSAuth makes Tor advertise the username/password method
// and, when a client offers it, PICK it (0x02) over "no auth". Tor then rejects
// empty credentials with "invalid username/password", so a client that offers
// user/pass unconditionally fails even though no credentials were configured.
type socks5Server struct {
	ln      net.Listener
	torLike bool
	mu      sync.Mutex
	asked   []string
}

func newSocks5Server(t *testing.T) *socks5Server {
	t.Helper()
	return newSocks5ServerMode(t, false)
}

func newSocks5ServerMode(t *testing.T, torLike bool) *socks5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	s := &socks5Server{ln: ln, torLike: torLike}
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

func (s *socks5Server) target() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.asked) == 0 {
		return ""
	}
	return s.asked[len(s.asked)-1]
}

func (s *socks5Server) serve() {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *socks5Server) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 512)
	// Greeting: version, nmethods, methods. Reply "no auth".
	if _, err := c.Read(buf[:2]); err != nil {
		return
	}
	n := int(buf[1])
	if _, err := readFull(c, buf[:n]); err != nil {
		return
	}
	if s.torLike && bytes.Contains(buf[:n], []byte{0x02}) {
		// Username/password was offered: Tor picks it over "no auth".
		if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		// RFC 1929: version, ulen, user, plen, pass.
		if _, err := readFull(c, buf[:2]); err != nil {
			return
		}
		ulen := int(buf[1])
		if _, err := readFull(c, buf[:ulen]); err != nil {
			return
		}
		user := string(buf[:ulen])
		if _, err := readFull(c, buf[:1]); err != nil {
			return
		}
		plen := int(buf[0])
		if _, err := readFull(c, buf[:plen]); err != nil {
			return
		}
		if user == "" {
			// Empty credentials: what Tor refuses with "invalid username/password".
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	// Request: version, cmd, rsv, atyp.
	if _, err := readFull(c, buf[:4]); err != nil {
		return
	}
	if buf[0] != 0x05 || buf[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := readFull(c, buf[:4]); err != nil {
			return
		}
		host = netip.AddrFrom4([4]byte{buf[0], buf[1], buf[2], buf[3]}).String()
	case 0x03:
		if _, err := readFull(c, buf[:1]); err != nil {
			return
		}
		l := int(buf[0])
		if _, err := readFull(c, buf[:l]); err != nil {
			return
		}
		host = string(buf[:l])
	default:
		return
	}
	if _, err := readFull(c, buf[:2]); err != nil {
		return
	}
	port := int(buf[0])<<8 | int(buf[1])
	s.mu.Lock()
	s.asked = append(s.asked, net.JoinHostPort(host, itoa(port)))
	s.mu.Unlock()
	// Success, then echo nothing: the test only needs the tunnel to open.
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90})
}

func readFull(c net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := c.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b []byte
	for v > 0 {
		b = append([]byte{byte('0' + v%10)}, b...)
		v /= 10
	}
	return string(b)
}

// The upstream is handed the domain name for socks5 so the exit proxy resolves
// it (Tor needs the name for .onion and refuses local resolution).
func TestDialPinnedSocks5UpstreamGetsHostname(t *testing.T) {
	up := newSocks5Server(t)
	upURL := "socks5://" + up.ln.Addr().String()
	p, err := NewEgressPolicy("up-egress", []string{"allowed.example"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	p.Resolver = tableResolver(map[string][]string{"allowed.example": {"203.0.113.7"}})
	u, err := ParseUpstreamProxy(upURL)
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	p.Upstream = u

	conn, addr, err := p.DialPinned(context.Background(), "allowed.example", 443, "https")
	if err != nil {
		t.Fatalf("DialPinned: %v", err)
	}
	defer conn.Close()
	if got, want := addr.String(), "203.0.113.7"; got != want {
		t.Fatalf("pinned addr = %s, want %s", got, want)
	}
	if got, want := up.target(), "allowed.example:443"; got != want {
		t.Fatalf("upstream CONNECT target = %q, want %q", got, want)
	}
}

// The scope is enforced before the upstream is consulted: an out-of-scope target
// never reaches the upstream at all, so adding one cannot widen the policy.
func TestDialPinnedDeniesBeforeUpstream(t *testing.T) {
	up := newSocks5Server(t)
	p, err := NewEgressPolicy("up-egress", []string{"allowed.example"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	p.Resolver = tableResolver(map[string][]string{
		"allowed.example": {"203.0.113.7"},
		"evil.example":    {"203.0.113.7"},
	})
	u, err := ParseUpstreamProxy("socks5://" + up.ln.Addr().String())
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	p.Upstream = u

	if _, _, err := p.DialPinned(context.Background(), "evil.example", 443, "https"); err == nil {
		t.Fatal("out-of-scope host was allowed")
	}
	if got := up.target(); got != "" {
		t.Fatalf("upstream was contacted for a denied host: %q", got)
	}
}

// The HTTP proxy path must apply the upstream too, not only DialPinned.
func TestHTTPProxyUsesUpstream(t *testing.T) {
	up := newSocks5Server(t)
	p, err := NewEgressPolicy("up-egress", []string{"allowed.example"}, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	p.Resolver = tableResolver(map[string][]string{"allowed.example": {"203.0.113.7"}})
	u, err := ParseUpstreamProxy("socks5://" + up.ln.Addr().String())
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	p.Upstream = u

	px := NewEgressProxy(p)
	srv := httptest.NewServer(px)
	defer srv.Close()

	// Write the absolute-form request line by hand: net/http refuses to send one
	// from a client request, and that form is exactly what a plain-HTTP proxy
	// client sends.
	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write([]byte("GET http://allowed.example:80/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	// The fake upstream does not relay an HTTP response, so the read may end in
	// an error; what matters is that it was used for the allowed host.
	_, _ = conn.Read(make([]byte, 64))
	if got, want := up.target(), "allowed.example:80"; got != want {
		t.Fatalf("upstream CONNECT target = %q, want %q", got, want)
	}
}

// ParseUpstreamProxy admits the schemes that can tunnel an arbitrary TCP
// connection and rejects the rest, so a bad value fails at startup instead of
// silently dialing targets directly.
func TestParseUpstreamProxy(t *testing.T) {
	ok := []struct{ raw, scheme, host string }{
		{"socks5://127.0.0.1:9050", "socks5", "127.0.0.1:9050"},
		{"http://proxy.example:3128", "http", "proxy.example:3128"},
		{"https://proxy.example:3128", "https", "proxy.example:3128"},
		{"socks5://user:pass@127.0.0.1:9050", "socks5", "127.0.0.1:9050"},
		{"  socks5://127.0.0.1:9050  ", "socks5", "127.0.0.1:9050"},
	}
	for _, c := range ok {
		u, err := ParseUpstreamProxy(c.raw)
		if err != nil {
			t.Fatalf("ParseUpstreamProxy(%q): %v", c.raw, err)
		}
		if u.Scheme != c.scheme || u.Host != c.host {
			t.Fatalf("ParseUpstreamProxy(%q) = %s://%s, want %s://%s", c.raw, u.Scheme, u.Host, c.scheme, c.host)
		}
	}
	if u, err := ParseUpstreamProxy(""); err != nil || u != nil {
		t.Fatalf("empty = (%v, %v), want (nil, nil)", u, err)
	}
	for _, raw := range []string{"ftp://127.0.0.1:21", "no-scheme", "socks5://", "/just/a/path"} {
		if _, err := ParseUpstreamProxy(raw); err == nil {
			t.Fatalf("ParseUpstreamProxy(%q) = nil error, want rejection", raw)
		}
	}
}

// A socks5 upstream with no credentials must offer ONLY "no authentication".
//
// Regression: the first version always built a proxy.Auth, and x/net/proxy
// replies with just username/password when one is present. A proxy that accepts
// only no-auth (Tor's default SocksPort, which sets IsolateSOCKSAuth) then
// refused the handshake with "invalid username/password" — every request failed
// even though the allowlist and the mapping were correct.
func TestDialPinnedSocks5WithoutCredentialsUsesNoAuth(t *testing.T) {
	up := newSocks5ServerMode(t, true)
	p, err := NewEgressPolicy("up-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	p.Resolver = tableResolver(map[string][]string{"allowed.example": {"203.0.113.7"}})
	u, err := ParseUpstreamProxy("socks5://" + up.ln.Addr().String())
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	p.Upstream = u

	conn, _, err := p.DialPinned(context.Background(), "allowed.example", 443, "https")
	if err != nil {
		t.Fatalf("DialPinned through a no-auth-only socks5 upstream: %v", err)
	}
	conn.Close()
	if got, want := up.target(), "allowed.example:443"; got != want {
		t.Fatalf("upstream CONNECT target = %q, want %q", got, want)
	}
}

// Credentials in the URL must still be sent as username/password.
func TestDialPinnedSocks5WithCredentials(t *testing.T) {
	up := newSocks5Server(t)
	p, err := NewEgressPolicy("up-egress", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	p.Resolver = tableResolver(map[string][]string{"allowed.example": {"203.0.113.7"}})
	u, err := ParseUpstreamProxy("socks5://user:pass@" + up.ln.Addr().String())
	if err != nil {
		t.Fatalf("parse upstream: %v", err)
	}
	if u.User == nil {
		t.Fatal("credentials were dropped by ParseUpstreamProxy")
	}
	p.Upstream = u

	conn, _, err := p.DialPinned(context.Background(), "allowed.example", 443, "https")
	if err != nil {
		t.Fatalf("DialPinned with credentials: %v", err)
	}
	conn.Close()
}
