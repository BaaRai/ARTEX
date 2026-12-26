package sandbox

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// EnvEgressUpstream names the optional SOCKS5 upstream a task's egress proxy
// sends every allowed target connection through instead of dialling the
// target itself (for example a local Tor client: socks5h://host:9050).
// It is runner/operator configuration: the worker never sees it, cannot set
// it, and no task scope or exec environment can change it. It only changes
// the last hop of a connection the policy already allowed; scope, deny rules,
// DNS pinning, the never-list and the audit log still decide every target,
// and there is no fallback to a direct connection when the upstream is
// unreachable.
const EnvEgressUpstream = "ARTEX_EGRESS_UPSTREAM"

// DefaultUpstreamTimeout bounds the TCP connect and the SOCKS5 handshake to
// the upstream.
const DefaultUpstreamTimeout = 15 * time.Second

// EgressUpstream is a SOCKS5 (RFC 1928 CONNECT) upstream. The proxy sends the
// pinned target IP as a literal address (ATYP 0x01/0x04), never a hostname:
// the policy has already resolved and pinned the name, and a name sent to the
// upstream would let it resolve again, reopening the DNS-rebinding window.
type EgressUpstream struct {
	// Addr is the upstream's host:port.
	Addr string
	// Username and Password are optional RFC 1929 credentials.
	Username string
	Password string
	// DialContext opens the TCP connection to Addr; nil uses a net.Dialer.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// Timeout bounds the connect and handshake; zero uses DefaultUpstreamTimeout.
	Timeout time.Duration
}

// ParseEgressUpstream parses EnvEgressUpstream. Empty returns (nil, nil): no
// upstream, direct dials as before. Only socks5:// and socks5h:// are
// accepted; both behave the same here because targets are sent as pinned IP
// literals, so the name-resolution difference between the schemes does not
// apply. Anything else is refused rather than silently treated as direct.
func ParseEgressUpstream(raw string) (*EgressUpstream, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		// url.Parse errors embed the raw URL (and with it any password in the
		// userinfo). The value is runner/operator input that can end up in a
		// startup log, so never echo it or the parser error: report a fixed
		// message instead.
		return nil, fmt.Errorf("invalid %s: malformed URL", EnvEgressUpstream)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("invalid %s: scheme must be socks5 or socks5h, got %q", EnvEgressUpstream, u.Scheme)
	}
	if (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("invalid %s: unexpected URL path, query or fragment", EnvEgressUpstream)
	}
	host := u.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid %s: missing host", EnvEgressUpstream)
	}
	portStr := u.Port()
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid %s: host:port with a port from 1 to 65535 is required", EnvEgressUpstream)
	}
	out := &EgressUpstream{Addr: net.JoinHostPort(host, strconv.Itoa(port))}
	if u.User != nil {
		out.Username = u.User.Username()
		out.Password, _ = u.User.Password()
		if len(out.Username) > 255 || len(out.Password) > 255 {
			return nil, fmt.Errorf("invalid %s: credentials exceed 255 bytes", EnvEgressUpstream)
		}
	}
	return out, nil
}

// String returns the upstream endpoint without credentials, for logs and the
// audit entries: the pinned-IP CONNECT makes socks5 and socks5h equivalent,
// so the canonical form is socks5h://host:port.
func (u *EgressUpstream) String() string {
	if u == nil {
		return ""
	}
	return "socks5h://" + u.Addr
}

// dialTarget opens one SOCKS5 CONNECT to the pinned target through the
// upstream. It never falls back to a direct dial: any failure is returned as
// an error so the caller reports the connection as failed.
func (u *EgressUpstream) dialTarget(ctx context.Context, addr netip.Addr, port int) (net.Conn, error) {
	addr = addr.Unmap()
	if !addr.IsValid() || (!addr.Is4() && !addr.Is6()) || port <= 0 || port > 65535 {
		return nil, errors.New("invalid pinned target")
	}
	timeout := u.Timeout
	if timeout <= 0 {
		timeout = DefaultUpstreamTimeout
	}
	dialFn := u.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
		dialFn = d.DialContext
	}
	conn, err := dialFn(ctx, "tcp", u.Addr)
	if err != nil {
		return nil, fmt.Errorf("dial egress upstream %s: %w", u.Addr, err)
	}
	// The handshake reads and writes can block. Closing the connection when the
	// caller's context ends aborts them promptly instead of waiting for the
	// socket deadline. stop() detaches the watcher before returning a live
	// connection.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	br, err := u.handshake(conn, addr, port, timeout)
	detached := stop()
	if err != nil {
		_ = conn.Close()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("dial egress upstream %s: %w", u.Addr, ctx.Err())
		}
		return nil, err
	}
	if !detached {
		// The context ended while the handshake was finishing; the conn may
		// already be closed by the watcher, so never hand it out.
		_ = conn.Close()
		return nil, fmt.Errorf("dial egress upstream %s: %w", u.Addr, context.Cause(ctx))
	}
	// Keep bytes the upstream buffered after its reply (the target may have
	// sent a banner already, as SSH does) readable through the returned conn.
	return &bufferedConn{Conn: conn, r: br}, nil
}

// handshake performs the SOCKS5 greeting, optional username/password
// authentication, the CONNECT request for the pinned IP, and reads the reply.
// It returns the bufio.Reader that holds any bytes already read past the reply.
func (u *EgressUpstream) handshake(conn net.Conn, addr netip.Addr, port int, timeout time.Duration) (*bufio.Reader, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, fmt.Errorf("egress upstream %s: set deadline: %w", u.Addr, err)
	}
	br := bufio.NewReader(conn)

	// 1) Greeting: VER, NMETHODS, METHODS.
	methods := []byte{0x00}
	if u.Username != "" {
		// Offer username/password first; Tor accepts either, and a server that
		// only allows no-auth can still pick 0x00.
		methods = []byte{0x02, 0x00}
	}
	greeting := append([]byte{0x05, byte(len(methods))}, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return nil, fmt.Errorf("egress upstream %s: send greeting: %w", u.Addr, err)
	}
	sel := make([]byte, 2)
	if _, err := io.ReadFull(br, sel); err != nil {
		return nil, fmt.Errorf("egress upstream %s: read greeting reply: %w", u.Addr, err)
	}
	if sel[0] != 0x05 {
		return nil, fmt.Errorf("egress upstream %s: not a SOCKS5 server (version %d)", u.Addr, sel[0])
	}
	switch sel[1] {
	case 0x00:
		// No authentication.
	case 0x02:
		if u.Username == "" {
			return nil, fmt.Errorf("egress upstream %s: requires username/password authentication", u.Addr)
		}
		auth := []byte{0x01, byte(len(u.Username))}
		auth = append(auth, u.Username...)
		auth = append(auth, byte(len(u.Password)))
		auth = append(auth, u.Password...)
		if _, err := conn.Write(auth); err != nil {
			return nil, fmt.Errorf("egress upstream %s: send authentication: %w", u.Addr, err)
		}
		aresp := make([]byte, 2)
		if _, err := io.ReadFull(br, aresp); err != nil {
			return nil, fmt.Errorf("egress upstream %s: read authentication reply: %w", u.Addr, err)
		}
		if aresp[0] != 0x01 || aresp[1] != 0x00 {
			return nil, fmt.Errorf("egress upstream %s: SOCKS5 authentication refused (status 0x%02x)", u.Addr, aresp[1])
		}
	default:
		return nil, fmt.Errorf("egress upstream %s: no acceptable SOCKS5 authentication method (0x%02x)", u.Addr, sel[1])
	}

	// 2) CONNECT with the pinned address literal.
	req := []byte{0x05, 0x01, 0x00}
	if addr.Is4() {
		b := addr.As4()
		req = append(req, 0x01, b[0], b[1], b[2], b[3])
	} else {
		b := addr.As16()
		req = append(req, 0x04)
		req = append(req, b[:]...)
	}
	req = append(req, byte(port>>8), byte(port&0xff))
	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("egress upstream %s: send CONNECT: %w", u.Addr, err)
	}

	// 3) Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(br, hdr); err != nil {
		return nil, fmt.Errorf("egress upstream %s: read CONNECT reply: %w", u.Addr, err)
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("egress upstream %s: bad CONNECT reply version %d", u.Addr, hdr[0])
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("egress upstream %s: CONNECT to %s refused: %s", u.Addr, net.JoinHostPort(addr.String(), strconv.Itoa(port)), socks5ReplyText(hdr[1]))
	}
	var bndLen int
	switch hdr[3] {
	case 0x01:
		bndLen = 4
	case 0x03:
		l, err := br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("egress upstream %s: read bound address length: %w", u.Addr, err)
		}
		bndLen = int(l)
	case 0x04:
		bndLen = 16
	default:
		return nil, fmt.Errorf("egress upstream %s: bad CONNECT reply address type 0x%02x", u.Addr, hdr[3])
	}
	if _, err := io.ReadFull(br, make([]byte, bndLen+2)); err != nil {
		return nil, fmt.Errorf("egress upstream %s: read bound address: %w", u.Addr, err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("egress upstream %s: clear deadline: %w", u.Addr, err)
	}
	return br, nil
}

// socks5ReplyText names a SOCKS5 reply code (RFC 1928 §6).
func socks5ReplyText(code byte) string {
	switch code {
	case 0x01:
		return "general SOCKS server failure"
	case 0x02:
		return "connection not allowed by ruleset"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return fmt.Sprintf("reply code 0x%02x", code)
	}
}
