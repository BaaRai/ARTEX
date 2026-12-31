// Package egressroute holds the route on which the traffic of the panel process
// leaves: direct, as configured elsewhere, or through artex-vpn.
//
// Connections come in three kinds: to targets, to the LLM and to services
// (notifications and the update check). On the route "vpn" targets always use the
// VPN, the other two when their switch is on. Whatever uses the VPN never falls
// back to a direct connection or to the local DNS.
package egressroute

import (
	"cmp"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/net/proxy"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

// LLMPrivateEndpointsEnv lists private model endpoints as host:port, separated by
// commas. Their hosts are never reached through the VPN.
const LLMPrivateEndpointsEnv = "ARTEX_LLM_PRIVATE_ENDPOINTS"

// Route is the route of the panel process. The zero value is the direct route.
type Route struct {
	VPN bool
	// Socks is the SOCKS5 server of artex-vpn (vpnapi.SocksURL). It holds the
	// token. While VPN is set and Socks is nil, nothing covered can connect.
	Socks *url.URL
	// LLM and Services send that traffic through the VPN too.
	LLM, Services bool
}

// DialFunc is the type of net.Dialer.DialContext.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

type kind int

const (
	kindTarget kind = iota
	kindLLM
	kindService
	kinds
)

type state struct {
	Route
	resolver *net.Resolver
}

// through reports whether connections of kind k use the VPN.
func (s *state) through(k kind) bool {
	return s.VPN && (k == kindTarget || k == kindLLM && s.LLM || k == kindService && s.Services)
}

// path identifies the way connections of kind k take. "" is direct.
func (s *state) path(k kind) string {
	switch {
	case !s.through(k):
		return ""
	case s.Socks == nil:
		return "blocked"
	}
	return s.Socks.String()
}

// proxy returns the SOCKS server for connections of kind k, nil when they do not
// use the VPN.
func (s *state) proxy(k kind) (*url.URL, error) {
	if !s.through(k) {
		return nil, nil
	}
	if s.Socks == nil {
		return nil, errNoServer
	}
	return s.Socks, nil
}

var (
	errNoServer = errors.New("the VPN is not available")
	errNoAnswer = errors.New("no answer from the VPN")
	errRefused  = errors.New("refused by the VPN")
	errNetwork  = errors.New("only TCP can go through the VPN")
	errThisHost = errors.New("addresses of this host are not available while the VPN is on")
	errChanged  = errors.New("the egress route changed while connecting")

	// ErrUDP is returned instead of sending a datagram on the route "vpn".
	ErrUDP = errors.New("UDP is not available while the VPN is on: it carries only TCP and DNS")
)

var (
	setMu   sync.Mutex
	current atomic.Pointer[state]
	conns   [kinds]connSet

	targetEpoch atomic.Uint64

	// enabled outlives the removal of the secret from the environment.
	enabled atomic.Bool
)

func init() { current.Store(&state{}) }

// Enabled reports whether this process can use the VPN at all, which takes
// vpnapi.EnvToken. If not, everything works as if this package did not exist.
func Enabled() bool {
	return enabled.Load() || current.Load().VPN || os.Getenv(vpnapi.EnvToken) != ""
}

// SetEnabled records whether the process has the token. The server calls it before
// it removes the token from the environment. The start of the process is too early
// to look: the server gets its secrets back only in main (server.SealProcessEnv).
func SetEnabled(on bool) { enabled.Store(on) }

// Set makes r the route of new connections. It closes the open ones of every kind
// that r sends another way.
func Set(r Route) {
	setMu.Lock()
	defer setMu.Unlock()
	next := &state{Route: r}
	if r.Socks != nil {
		socks := *r.Socks
		next.Socks = &socks
		next.resolver = vpnapi.Resolver(&socks)
	}
	prev := current.Swap(next)
	if prev.path(kindTarget) != next.path(kindTarget) {
		targetEpoch.Add(1)
	}
	for k := range kinds {
		if prev.path(k) != next.path(k) {
			conns[k].closeAll()
		}
	}
}

// Current returns the route that was Set last.
func Current() Route { return current.Load().Route }

// TargetEpoch changes when connections to targets take another way, and with
// CloseTargets. An address that was looked up in another epoch may be wrong now.
func TargetEpoch() uint64 { return targetEpoch.Load() }

// TargetProxy is an http.Transport.Proxy for connections to targets.
func TargetProxy(*http.Request) (*url.URL, error) { return current.Load().proxy(kindTarget) }

// ServiceProxy is an http.Transport.Proxy for connections to services.
func ServiceProxy(*http.Request) (*url.URL, error) { return current.Load().proxy(kindService) }

// LLMProxy returns an http.Transport.Proxy for connections to the LLM. The VPN
// takes the place of the proxy own names, which may be nil. An endpoint of the
// user's own network keeps own. The transport also needs TrackLLM.
func LLMProxy(own func(*http.Request) (*url.URL, error)) func(*http.Request) (*url.URL, error) {
	return func(r *http.Request) (*url.URL, error) {
		if s := current.Load(); s.through(kindLLM) && !isLocalLLM(r.URL.Hostname()) {
			return s.proxy(kindLLM)
		}
		if own == nil {
			return nil, nil
		}
		return own(r)
	}
}

// LLMThroughVPN reports whether LLMProxy sends requests for host through the VPN.
func LLMThroughVPN(host string) bool {
	return current.Load().through(kindLLM) && !isLocalLLM(host)
}

type routeKey struct{}

// WithRoute ties ctx to the route of now: a connection that a dialer of this
// package opens for this context fails if its way has changed since. Whoever
// chooses a proxy calls it first, so the choice is still right when the connection
// is open. A ctx that is tied already stays as it is.
func WithRoute(ctx context.Context) context.Context {
	if _, tied := ctx.Value(routeKey{}).(*state); tied {
		return ctx
	}
	return context.WithValue(ctx, routeKey{}, current.Load())
}

// TrackLLM makes Set close the connections of dial when the way to the LLM
// changes. HTTP/2 needs that: net/http goes on using an open connection to a host
// although the request now has another proxy.
func TrackLLM(dial DialFunc) DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !Enabled() {
			return dial(ctx, network, addr)
		}
		s, ok := ctx.Value(routeKey{}).(*state)
		if !ok {
			s = current.Load()
		}
		if current.Load().path(kindLLM) != s.path(kindLLM) {
			return nil, errChanged // before dial asks the local DNS
		}
		c, err := dial(ctx, network, addr)
		if err != nil {
			if ctx.Err() == nil && IsSocksAddr(addr) {
				// The original names the server and the local DNS.
				return nil, &net.OpError{Op: "dial", Net: network, Err: errNoServer}
			}
			return nil, err
		}
		return s.track(kindLLM, c)
	}
}

// LLMTransport makes every request of rt choose its proxy and open its connection
// on the same route. rt uses LLMProxy and TrackLLM.
func LLMTransport(rt http.RoundTripper) http.RoundTripper { return llmTransport{rt} }

type llmTransport struct{ http.RoundTripper }

func (t llmTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if Enabled() {
		r = r.WithContext(WithRoute(r.Context()))
	}
	return t.RoundTripper.RoundTrip(r)
}

var (
	listenersMu sync.Mutex
	listeners   = map[*string]struct{}{}
)

// RegisterListener names a listener of the panel itself, host:port as it was given
// to net.Listen. Dialers reach it directly while the VPN is on. Nothing else on
// this host is, because a program there may forward to the internet.
func RegisterListener(addr string) (forget func()) {
	listenersMu.Lock()
	defer listenersMu.Unlock()
	listeners[&addr] = struct{}{}
	return func() {
		listenersMu.Lock()
		defer listenersMu.Unlock()
		delete(listeners, &addr)
	}
}

func isListener(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	listenersMu.Lock()
	defer listenersMu.Unlock()
	for l := range listeners {
		if strings.EqualFold(*l, addr) {
			return true
		}
		h, p, err := net.SplitHostPort(*l)
		if err != nil || p != port || !isThisHost(host) {
			continue
		}
		if ip, err := netip.ParseAddr(h); h == "" || err == nil && ip.IsUnspecified() {
			return true // it listens on every address
		}
	}
	return false
}

// DialTarget returns d.DialContext for connections to targets. While the VPN is on
// they go through it, except to the VPN server and to what RegisterListener names.
// Other addresses of this host are refused then.
//
// d.Control may refuse addresses. It then sees every address of the target, looked
// up through the VPN, and only an address it accepted is dialled. It gets no
// syscall.RawConn in that case.
func DialTarget(d *net.Dialer) DialFunc { return dialer(kindTarget, d) }

// DialService is DialTarget for services.
func DialService(d *net.Dialer) DialFunc { return dialer(kindService, d) }

// DialLLM is DialTarget for an LLM that is reached without a proxy of its own.
func DialLLM(d *net.Dialer) DialFunc { return dialer(kindLLM, d) }

func dialer(k kind, d *net.Dialer) DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		s := current.Load()
		host, _, err := net.SplitHostPort(addr)
		localLLM := err == nil && k == kindLLM && isLocalLLM(host)
		if localLLM || !Enabled() {
			return d.DialContext(ctx, network, addr)
		}
		if chosen, ok := ctx.Value(routeKey{}).(*state); ok && chosen.path(k) != s.path(k) {
			return nil, errChanged
		}
		var c net.Conn
		if s.through(k) && !s.isSocks(addr) && !isListener(addr) {
			if err == nil && isThisHost(host) {
				return nil, &net.OpError{Op: "dial", Net: network, Addr: hostPort(addr), Err: errThisHost}
			}
			c, err = s.dial(ctx, d, network, addr)
		} else {
			c, err = d.DialContext(ctx, network, addr)
		}
		if err != nil {
			return nil, err
		}
		return s.track(k, c)
	}
}

// track registers c, which was opened on the route s.
func (s *state) track(k kind, c net.Conn) (net.Conn, error) {
	tc := &trackedConn{Conn: c, set: &conns[k]}
	tc.set.add(tc)
	// Checked after add: a Set before this line is seen here, a later one finds c.
	if current.Load().path(k) != s.path(k) {
		tc.Close()
		return nil, errChanged
	}
	return tc, nil
}

const dialTimeout = 30 * time.Second

func (s *state) dial(ctx context.Context, d *net.Dialer, network, addr string) (net.Conn, error) {
	fail := func(err error) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Addr: hostPort(addr), Err: err}
	}
	if s.Socks == nil {
		return fail(errNoServer)
	}
	if !strings.HasPrefix(network, "tcp") {
		return fail(errNetwork)
	}
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(d.Timeout, dialTimeout))
	defer cancel()
	addrs := []string{addr}
	if d.Control != nil {
		var err error
		if addrs, err = s.allowed(ctx, d, network, addr); err != nil {
			return fail(err)
		}
	}
	var firstErr error
	for _, a := range addrs {
		c, err := s.connect(ctx, d, a)
		if err == nil {
			return c, nil
		}
		firstErr = cmp.Or(firstErr, err)
		if ctx.Err() != nil {
			break
		}
	}
	return fail(firstErr)
}

// allowed looks up addr and returns the addresses that d.Control accepts, IPv4
// first.
func (s *state) allowed(ctx context.Context, d *net.Dialer, network, addr string) ([]string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := s.lookup(ctx, "ip"+strings.TrimPrefix(network, "tcp"), host)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(ips, func(a, b netip.Addr) int { return cmp.Compare(a.BitLen(), b.BitLen()) })
	var out []string
	for _, ip := range ips {
		a, control := net.JoinHostPort(ip.String(), port), "tcp4"
		if ip.Is6() {
			control = "tcp6"
		}
		if e := d.Control(control, a, nil); e != nil {
			err = cmp.Or(err, e)
			continue
		}
		out = append(out, a)
	}
	if len(out) == 0 {
		return nil, err
	}
	return out, nil
}

// connect opens addr through the SOCKS server. Its errors name neither the server
// nor the local DNS.
func (s *state) connect(ctx context.Context, d *net.Dialer, addr string) (net.Conn, error) {
	// The connection to the server is returned instead of the wrapper of the
	// SOCKS library, which hides CloseWrite.
	server := &serverDialer{Dialer: net.Dialer{KeepAlive: d.KeepAlive}}
	password, _ := s.Socks.User.Password()
	socks, err := proxy.SOCKS5("tcp", s.Socks.Host, &proxy.Auth{User: s.Socks.User.Username(), Password: password}, server)
	if err != nil {
		return nil, errNoServer
	}
	if _, err = socks.(proxy.ContextDialer).DialContext(ctx, "tcp", addr); err == nil {
		return server.conn, nil
	}
	if server.conn != nil {
		server.conn.Close()
	}
	// The library reports the reply of the server only as text.
	switch text := err.Error(); {
	case ctx.Err() != nil:
		return nil, ctx.Err()
	case server.conn == nil:
		return nil, errNoServer
	case strings.HasSuffix(text, "connection refused"):
		return nil, syscall.ECONNREFUSED
	case strings.HasSuffix(text, "host unreachable"):
		return nil, syscall.EHOSTUNREACH
	case strings.HasSuffix(text, "connection not allowed by ruleset"):
		return nil, errRefused
	}
	return nil, errNoAnswer
}

type serverDialer struct {
	net.Dialer
	conn net.Conn
}

func (d *serverDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, addr)
	if err == nil {
		d.conn = c
	}
	return c, err
}

func (d *serverDialer) Dial(network, addr string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, addr)
}

type hostPort string

func (hostPort) Network() string  { return "tcp" }
func (a hostPort) String() string { return string(a) }

// LookupNetIP looks up a target: through the DNS of the VPN while it is on, else
// like net.DefaultResolver.
func LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if s := current.Load(); s.through(kindTarget) {
		return s.lookup(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// LookupLLM is LookupNetIP for the host of an LLM endpoint.
func LookupLLM(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if s := current.Load(); s.through(kindLLM) && !isLocalLLM(host) {
		return s.lookup(ctx, network, host)
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}

// lookup asks the DNS of the VPN. Its errors are *net.DNSError, as those of
// net.Resolver, but do not name a server.
func (s *state) lookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if s.resolver == nil {
		return nil, &net.DNSError{Err: errNoServer.Error(), Name: host, IsTemporary: true}
	}
	name := host
	// A rooted name does not go through the search domains of this network.
	if _, err := netip.ParseAddr(host); err != nil && host != "" && !strings.HasSuffix(host, ".") {
		name += "."
	}
	ips, err := s.resolver.LookupNetIP(ctx, network, name)
	if err == nil {
		for i := range ips {
			ips[i] = ips[i].Unmap()
		}
		return ips, nil
	}
	out := &net.DNSError{UnwrapErr: ctx.Err(), Err: "no answer from the DNS of the VPN", Name: host, IsTemporary: true}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		out.IsTimeout = dnsErr.IsTimeout
		if dnsErr.IsNotFound {
			out.Err, out.IsNotFound, out.IsTemporary = "no such host", true, false
		}
	}
	return nil, out
}

// IsSocksAddr reports whether addr, host:port, is the SOCKS server of the VPN.
func IsSocksAddr(addr string) bool { return current.Load().isSocks(addr) }

func (s *state) isSocks(addr string) bool {
	if !s.VPN || s.Socks == nil {
		return false
	}
	if strings.EqualFold(addr, s.Socks.Host) {
		return true
	}
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || s.Socks.Port() != strconv.Itoa(int(ap.Port())) {
		return false
	}
	if _, err := netip.ParseAddr(s.Socks.Hostname()); err == nil {
		return false
	}
	// The server is usually a container name, which only the local DNS knows.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", s.Socks.Hostname())
	return err == nil && slices.ContainsFunc(ips, func(ip netip.Addr) bool { return ip.Unmap() == ap.Addr().Unmap() })
}

func isThisHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
}

// isLocalLLM reports whether host is a model endpoint of the user's own network,
// which the VPN cannot reach.
func isLocalLLM(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || isListedLLM(ip.WithZone("").String())
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host != "" && (!strings.Contains(host, ".") || strings.HasSuffix(host, ".localhost") ||
		host == "host.docker.internal" || isListedLLM(host))
}

func isListedLLM(host string) bool {
	for entry := range strings.SplitSeq(os.Getenv(LLMPrivateEndpointsEnv), ",") {
		h, _, err := net.SplitHostPort(strings.TrimSpace(entry))
		if err != nil {
			continue
		}
		if ip, err := netip.ParseAddr(h); err == nil {
			h = ip.Unmap().WithZone("").String()
		}
		if strings.EqualFold(strings.TrimSuffix(h, "."), host) {
			return true
		}
	}
	return false
}

// CloseTargets closes every connection to a target that DialTarget opened, and
// what TrackTarget holds.
func CloseTargets() {
	targetEpoch.Add(1)
	conns[kindTarget].closeAll()
}

// TrackTarget makes CloseTargets, and Set when targets take another way, close c.
// The caller calls forget when it has closed c itself.
func TrackTarget(c io.Closer) (forget func()) {
	conns[kindTarget].add(c)
	return func() { conns[kindTarget].remove(c) }
}

// Pin is WithRoute for a call that chooses its proxy once and may then follow
// redirects: a change of the way to targets, and CloseTargets, also end the context.
// The caller calls done when the call is over.
func Pin(ctx context.Context) (_ context.Context, done func()) {
	if !Enabled() {
		return ctx, func() {}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	// Before WithRoute: a change in between is then noticed by one of the two.
	forget := TrackTarget(&closer{func() { cancel(errChanged) }})
	return WithRoute(ctx), func() {
		forget()
		cancel(nil)
	}
}

// closer is a pointer in connSet, which needs something it can compare.
type closer struct{ close func() }

func (c *closer) Close() error {
	c.close()
	return nil
}

type connSet struct {
	mu   sync.Mutex
	open map[io.Closer]struct{}
}

func (s *connSet) add(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[io.Closer]struct{}{}
	}
	s.open[c] = struct{}{}
}

func (s *connSet) remove(c io.Closer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.open, c)
}

func (s *connSet) closeAll() {
	s.mu.Lock()
	open := s.open
	s.open = nil
	s.mu.Unlock()
	for c := range open {
		c.Close()
	}
}

type trackedConn struct {
	net.Conn
	set *connSet
}

func (c *trackedConn) Close() error {
	c.set.remove(c)
	return c.Conn.Close()
}

// CloseWrite keeps the half-close of TCP, which relays use.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return c.Conn.Close()
}
