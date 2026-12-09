package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	xproxy "golang.org/x/net/proxy"
)

// EnvEgressUpstream names the environment variable that makes a task's egress
// proxy reach its targets through one more proxy (an SSH -D tunnel, a VPN
// gateway, a customer jump host). The runner reads it and hands it to every
// egress proxy it creates; the worker never sees it.
const EnvEgressUpstream = "ARTEX_EGRESS_UPSTREAM_PROXY"

// ErrUpstreamUnavailable reports that the upstream proxy could not be reached.
// The egress proxy never answers it with a direct connection: a worker whose
// tunnel is down has no egress at all, so a target never sees the real source
// address.
var ErrUpstreamUnavailable = errors.New("egress upstream proxy unavailable")

const upstreamDialTimeout = 15 * time.Second

// ParseUpstreamProxy validates an upstream proxy URL. It accepts socks5://,
// socks5h:// and http:// (CONNECT) with optional user:pass. An https:// proxy
// is refused, not downgraded.
func ParseUpstreamProxy(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, errors.New("not a valid URL")
	}
	switch u.Scheme {
	case "socks5", "socks5h", "http":
	case "":
		return nil, errors.New("missing scheme (use socks5://host:port or http://host:port)")
	default:
		return nil, fmt.Errorf("unsupported scheme %q (use socks5, socks5h or http)", u.Scheme)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, errors.New("missing host or port")
	}
	return u, nil
}

// RedactProxyURL is the form of an upstream proxy URL that is safe to log:
// scheme and host:port, never credentials.
func RedactProxyURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "(invalid)"
	}
	return u.Scheme + "://" + u.Host
}

// upstreamDialError marks a failure to reach the upstream proxy itself, as
// opposed to a failure the upstream reports about the target.
type upstreamDialError struct{ err error }

func (e *upstreamDialError) Error() string { return e.err.Error() }
func (e *upstreamDialError) Unwrap() error { return e.err }

type dialerFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func (f dialerFunc) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return f(ctx, network, addr)
}

func (f dialerFunc) Dial(network, addr string) (net.Conn, error) {
	return f(context.Background(), network, addr)
}

// NewUpstreamDialer returns an EgressPolicy.Dialer that connects to every
// target through the upstream proxy. The address it is given is the one the
// policy already resolved and pinned, so a name is never resolved a second time
// on the far side. A failure to reach the proxy is reported as
// ErrUpstreamUnavailable and never retried directly.
func NewUpstreamDialer(raw string) (func(ctx context.Context, network, addr string) (net.Conn, error), error) {
	u, err := ParseUpstreamProxy(raw)
	if err != nil {
		return nil, err
	}
	proxyAddr := u.Host
	toProxy := dialerFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
		d := &net.Dialer{Timeout: upstreamDialTimeout, KeepAlive: 30 * time.Second}
		c, err := d.DialContext(ctx, network, addr)
		if err != nil {
			return nil, &upstreamDialError{err}
		}
		return c, nil
	})

	var dial func(ctx context.Context, network, addr string) (net.Conn, error)
	switch u.Scheme {
	case "socks5", "socks5h":
		var auth *xproxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &xproxy.Auth{User: u.User.Username(), Password: pw}
		}
		sd, err := xproxy.SOCKS5("tcp", proxyAddr, auth, toProxy)
		if err != nil {
			return nil, err
		}
		cd, ok := sd.(xproxy.ContextDialer)
		if !ok {
			return nil, errors.New("socks5 dialer has no context support")
		}
		dial = cd.DialContext
	case "http":
		var authHeader string
		if u.User != nil {
			pw, _ := u.User.Password()
			authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+pw))
		}
		dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return httpConnect(ctx, toProxy, proxyAddr, authHeader, network, addr)
		}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err == nil {
			return c, nil
		}
		var de *upstreamDialError
		if errors.As(err, &de) {
			return nil, fmt.Errorf("%w (%s): %v", ErrUpstreamUnavailable, RedactProxyURL(raw), de.err)
		}
		return nil, err
	}, nil
}

// httpConnect opens a tunnel to addr through an HTTP proxy's CONNECT method.
func httpConnect(ctx context.Context, toProxy dialerFunc, proxyAddr, authHeader, network, addr string) (net.Conn, error) {
	conn, err := toProxy(ctx, network, proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(upstreamDialTimeout))
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n"
	if authHeader != "" {
		req += "Proxy-Authorization: " + authHeader + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, &upstreamDialError{err}
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, &upstreamDialError{err}
	}
	if resp.StatusCode != http.StatusOK {
		conn.Close()
		return nil, fmt.Errorf("upstream proxy refused CONNECT: %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		// Bytes the proxy sent right behind its 200 belong to the tunnel.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
