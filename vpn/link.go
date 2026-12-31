package vpn

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

const (
	// dialTimeout bounds a whole Dial, name lookup included.
	dialTimeout = 30 * time.Second
	// maxDialAddrs is how many addresses of a name are tried.
	maxDialAddrs = 6
)

// link is a connected tunnel. Everything relayed is dialled and tracked here,
// so that closing the link ends all of it and nothing can be opened after.
type link struct {
	info   Info
	dns    []netip.Addr
	dial   Dialer
	ctx    context.Context // ends with the link
	cancel context.CancelFunc

	mu     sync.Mutex
	closed bool
	open   map[io.Closer]struct{}
}

func newLink(info Info, dns []netip.Addr, dial Dialer) *link {
	l := &link{info: info, dial: dial, open: map[io.Closer]struct{}{}}
	for _, ip := range dns {
		if ip = ip.Unmap(); !slices.Contains(l.dns, ip) {
			l.dns = append(l.dns, ip)
		}
	}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	return l
}

func (l *link) close() {
	l.mu.Lock()
	open := l.open
	l.closed, l.open = true, nil
	l.mu.Unlock()
	l.cancel()
	for c := range open {
		c.Close()
	}
}

// track makes close close c too. It reports false if the link is closed.
func (l *link) track(c io.Closer) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return false
	}
	l.open[c] = struct{}{}
	return true
}

func (l *link) isClosed() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.closed
}

func (l *link) forget(c io.Closer) {
	l.mu.Lock()
	delete(l.open, c)
	l.mu.Unlock()
}

// carries reports whether ip may be dialled through the tunnel.
func (l *link) carries(ip netip.Addr) bool {
	if !ip.IsValid() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	// The kernel would deliver these inside the container.
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || slices.Contains(l.info.IPs, ip) {
		return false
	}
	sameFamily := func(own netip.Addr) bool { return own.Is4() == ip.Is4() }
	inRoute := func(p netip.Prefix) bool { return p.Contains(ip) }
	return slices.ContainsFunc(l.info.IPs, sameFamily) && slices.ContainsFunc(l.info.Routes, inRoute)
}

// dialIP connects to ip through the tunnel. It is the only place that opens a
// socket for relayed traffic.
func (l *link) dialIP(ctx context.Context, network string, ip netip.Addr, port uint16) (net.Conn, error) {
	if l.isClosed() || !l.carries(ip) {
		return nil, ErrBlocked
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(l.ctx, cancel)()
	conn, err := l.dial(ctx, network, netip.AddrPortFrom(ip, port).String())
	if err != nil {
		if l.isClosed() {
			return nil, ErrBlocked
		}
		return nil, err
	}
	tracked := &linkConn{Conn: conn, link: l}
	// The link may have closed since: conn belongs to a tunnel that is gone.
	if !l.track(tracked) {
		conn.Close()
		return nil, ErrBlocked
	}
	return tracked, nil
}

// linkConn is a connection through the tunnel.
type linkConn struct {
	net.Conn
	link *link
}

func (c *linkConn) Close() error {
	c.link.forget(c)
	return c.Conn.Close()
}

// CloseWrite sends the end of the stream and leaves the other direction open.
func (c *linkConn) CloseWrite() error { return closeWrite(c.Conn) }

func closeWrite(c net.Conn) error {
	if half, ok := c.(interface{ CloseWrite() error }); ok {
		return half.CloseWrite()
	}
	return errors.ErrUnsupported
}

// Dial connects to addr through the tunnel. A host name is looked up with the
// DNS servers of the VPN. It returns ErrBlocked unless connected.
func (m *Manager) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	l := m.current()
	if l == nil || (network != "tcp" && network != "tcp4" && network != "tcp6") {
		return nil, ErrBlocked
	}
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialTimeout)
	defer cancel()

	var ips []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else if ips, err = l.lookup(ctx, host); err != nil {
		return nil, err
	}
	ips = slices.DeleteFunc(ips, func(ip netip.Addr) bool {
		return !l.carries(ip) || (network == "tcp4" && !ip.Is4()) || (network == "tcp6" && !ip.Is6())
	})
	if len(ips) == 0 {
		return nil, ErrBlocked
	}
	ips = ips[:min(len(ips), maxDialAddrs)]
	var first error
	for i, ip := range ips {
		conn, err := l.dialShare(ctx, ip, uint16(port), len(ips)-i)
		if err == nil {
			return conn, nil
		}
		if first == nil {
			first = err
		}
		if ctx.Err() != nil {
			break
		}
	}
	return nil, first
}

// dialShare dials ip with an equal share of the time left for remaining
// addresses, so that one silent address does not use up all of it.
func (l *link) dialShare(ctx context.Context, ip netip.Addr, port uint16, remaining int) (net.Conn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Until(deadline)/time.Duration(remaining))
		defer cancel()
	}
	return l.dialIP(ctx, "tcp", ip, port)
}
