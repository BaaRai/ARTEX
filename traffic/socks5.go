package traffic

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// SocksServer is a minimal SOCKS5 (RFC 1928) listener for the tools that do not
// read HTTP_PROXY/HTTPS_PROXY — nmap via proxychains, or tun2socks routing a
// whole UID's raw-socket traffic. Its value is routing control (a global egress
// proxy, per-connection logging), not HTTP recording: a raw socket carries no
// HTTP semantics for the recorder to parse.
//
// CONNECT relays TCP; UDP ASSOCIATE relays datagrams (see relayUDP), which is
// what lets tun2socks carry the exec UID's DNS and -sU scans through the global
// egress proxy. BIND is not supported. A scanner that opens raw sockets never
// calls connect(), so a userspace proxy alone cannot see it — point tun2socks at
// this listener (start.sh, ARTEX_TUN_* knobs) to capture that IP traffic.
type SocksServer struct {
	ln       net.Listener
	upstream func() *url.URL // consulted per connection; nil result = dial direct
	closed   chan struct{}
	closeOnce sync.Once
	wg       sync.WaitGroup

	mu    sync.Mutex
	conns map[net.Conn]struct{} // live tunnels, force-closed by Close
}

// OpenSocks binds the SOCKS5 listener on addr. upstream, when non-nil, is
// consulted per connection: a non-nil URL routes the connection through that
// proxy (http, https or socks5 scheme, optional user:pass), nil dials direct.
func OpenSocks(addr string, upstream func() *url.URL) (*SocksServer, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &SocksServer{ln: ln, upstream: upstream, closed: make(chan struct{}), conns: make(map[net.Conn]struct{})}, nil
}

// Addr reports the bound listen address.
func (s *SocksServer) Addr() string { return s.ln.Addr().String() }

// Serve accepts connections until Close; it returns nil once closed.
func (s *SocksServer) Serve() error {
	for {
		c, err := s.ln.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return nil
			default:
				return err
			}
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
		}()
	}
}

// Close stops the listener, force-closes every live tunnel and waits for the
// handlers to drain. Without the force-close a keep-alive client that finished
// its request would hold the relay open forever and Close would hang.
func (s *SocksServer) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	err := s.ln.Close()
	s.mu.Lock()
	live := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		live = append(live, c)
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()
	for _, c := range live {
		c.Close()
	}
	s.wg.Wait()
	return err
}

// handshakeTimeout bounds the greeting + request read. The relay itself has no
// deadline: a tunneled session may idle for as long as the client needs.
const socksHandshakeTimeout = 30 * time.Second

// SOCKS5 protocol constants (RFC 1928).
const (
	socksVer = 0x05
	// Auth methods: 0x00 no auth, 0x02 user/password, 0xFF none acceptable.
	authNoAuth   = 0x00
	authUserPass = 0x02
	authNone     = 0xFF
	// Commands.
	cmdConnect  = 0x01
	cmdBind     = 0x02
	cmdUDPAssoc = 0x03
	// Address types.
	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04
	// Reply codes.
	repSucceeded             = 0x00
	repConnectionRefused     = 0x05
	repCommandNotSupported   = 0x07
	repAddressTypeNotSupport = 0x08
)

func (s *SocksServer) handle(c net.Conn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		c.Close()
	}()
	start := time.Now()
	c.SetDeadline(start.Add(socksHandshakeTimeout))
	cmd, dst, err := s.handshake(c)
	if err != nil {
		log.Printf("[socks5] handshake from %s failed: %v", c.RemoteAddr(), err)
		return
	}
	switch cmd {
	case cmdConnect:
		target, err := s.dialTarget(dst)
		if err != nil {
			writeSocksReply(c, repConnectionRefused)
			log.Printf("[socks5] dial %s failed: %v", dst, err)
			return
		}
		defer target.Close()
		writeSocksReply(c, repSucceeded)
		// Handshake done: the relay runs without a deadline.
		c.SetDeadline(time.Time{})
		up, down := relayPair(c, target)
		log.Printf("[socks5] %s -> %s (%d B up, %d B down, %s)", c.RemoteAddr(), dst, up, down, time.Since(start).Round(time.Millisecond))
	case cmdUDPAssoc:
		s.relayUDP(c, start)
	default:
		writeSocksReply(c, repCommandNotSupported)
	}
}

// handshake runs the greeting and request phases and returns the SOCKS command
// byte plus the destination as host:port. The caller decides how to serve the
// command (CONNECT relays TCP; UDP ASSOCIATE runs relayUDP).
func (s *SocksServer) handshake(c net.Conn) (byte, string, error) {
	if err := socksGreeting(c); err != nil {
		return 0, "", err
	}
	// Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT.
	var rh [4]byte
	if _, err := io.ReadFull(c, rh[:]); err != nil {
		return 0, "", err
	}
	if rh[0] != socksVer {
		return 0, "", fmt.Errorf("unsupported SOCKS version %d in request", rh[0])
	}
	cmd := rh[1]
	host, port, err := readSocksAddr(c, rh[3])
	if err != nil {
		writeSocksReply(c, repAddressTypeNotSupport)
		return 0, "", err
	}
	return cmd, net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

// socksGreeting runs the method-negotiation phase (and the optional user/pass
// sub-negotiation). Any credential is accepted; the point is to let clients that
// require auth complete the handshake.
func socksGreeting(c net.Conn) error {
	// Greeting: VER | NMETHODS | METHODS.
	var gh [2]byte
	if _, err := io.ReadFull(c, gh[:]); err != nil {
		return err
	}
	if gh[0] != socksVer {
		return fmt.Errorf("unsupported SOCKS version %d", gh[0])
	}
	methods := make([]byte, gh[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return err
	}
	chosen := byte(authNone)
	for _, m := range methods {
		if m == authNoAuth {
			chosen = authNoAuth
			break
		}
	}
	if chosen == authNone {
		for _, m := range methods {
			if m == authUserPass {
				chosen = authUserPass
				break
			}
		}
	}
	if _, err := c.Write([]byte{socksVer, chosen}); err != nil {
		return err
	}
	if chosen == authUserPass {
		// Sub-negotiation: 0x01 | ULEN | USER | PLEN | PASS. Any credentials pass.
		var sh [2]byte
		if _, err := io.ReadFull(c, sh[:]); err != nil {
			return err
		}
		if sh[0] != 0x01 {
			return fmt.Errorf("unexpected user/pass sub-negotiation version %d", sh[0])
		}
		if _, err := io.ReadFull(c, make([]byte, int(sh[1]))); err != nil {
			return err
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return err
		}
		if _, err := io.ReadFull(c, make([]byte, int(pl[0]))); err != nil {
			return err
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return err
		}
	}
	return nil
}

// readSocksAddr reads one ATYP-tagged address plus its 2-byte port.
func readSocksAddr(c net.Conn, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case atypIPv4:
		var addr [4]byte
		if _, err := io.ReadFull(c, addr[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(addr[:]).String()
	case atypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return "", 0, err
		}
		if l[0] == 0 {
			return "", 0, errors.New("empty domain")
		}
		dom := make([]byte, l[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case atypIPv6:
		var addr [16]byte
		if _, err := io.ReadFull(c, addr[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(addr[:]).String()
	default:
		return "", 0, fmt.Errorf("unsupported address type 0x%02x", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(c, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

// writeSocksReply sends the 10-byte success/failure reply. The bound address
// is irrelevant for a client-side CONNECT, so it stays 0.0.0.0:0.
func writeSocksReply(c net.Conn, rep byte) error {
	_, err := c.Write([]byte{socksVer, rep, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

// upstreamURL consults the upstream hook; a nil hook means direct dialing.
func (s *SocksServer) upstreamURL() *url.URL {
	if s.upstream == nil {
		return nil
	}
	return s.upstream()
}

// dialTarget opens the connection to dst, through the global egress proxy when
// one is configured — the same upstream the HTTP recording proxy honors.
//
// Tor (and any SOCKS5 upstream) blocks RFC1918 destinations by default, so a
// docker-internal MCP target (172.22.0.x) would be rejected with a general
// failure. When the upstream is a SOCKS5 proxy and the destination is a private
// address, dial direct instead: the container can reach its own docker network
// without going through the anonymizing exit, and the target sees the container
// IP rather than a tor exit node.
func (s *SocksServer) dialTarget(dst string) (net.Conn, error) {
	up := s.upstreamURL()
	if up == nil {
		return net.Dial("tcp", dst)
	}
	switch up.Scheme {
	case "socks5":
		if isPrivateHost(dst) {
			return net.Dial("tcp", dst)
		}
		d, err := proxy.SOCKS5("tcp", up.Host, socksAuth(up), proxy.Direct)
		if err != nil {
			return nil, err
		}
		return d.Dial("tcp", dst)
	case "http", "https":
		return dialHTTPProxy(up, dst)
	default:
		return net.Dial("tcp", dst)
	}
}

// isPrivateHost reports whether a host:port destination is an RFC1918 / loopback
// / link-local address that a SOCKS5 anonymizing proxy would refuse. Domain
// names are resolved and checked; a resolution failure falls through to the
// proxy (the proxy does its own DNS).
func isPrivateHost(dst string) bool {
	host, _, err := net.SplitHostPort(dst)
	if err != nil {
		host = dst
	}
	if ip := net.ParseIP(host); ip != nil {
		return isPrivateIP(ip)
	}
	// Domain: resolve and check. If resolution fails, let the proxy try.
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		return false
	}
	return isPrivateIP(ips[0])
}

// isPrivateIP reports whether ip is in a private, loopback, or link-local range.
func isPrivateIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	// IPv6 unique-local (fc00::/7) and IPv4-mapped private.
	if ip.To4() == nil && len(ip) == 16 {
		return ip[0]&0xfe == 0xfc
	}
	return false
}

func socksAuth(up *url.URL) *proxy.Auth {
	if up.User == nil {
		return nil
	}
	u := up.User.Username()
	p, _ := up.User.Password()
	return &proxy.Auth{User: u, Password: p}
}

// dialHTTPProxy tunnels dst through an http/https proxy with CONNECT.
func dialHTTPProxy(up *url.URL, dst string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: socksHandshakeTimeout}
	var (
		c   net.Conn
		err error
	)
	if up.Scheme == "https" {
		c, err = tls.DialWithDialer(dialer, "tcp", up.Host, nil)
	} else {
		c, err = dialer.Dial("tcp", up.Host)
	}
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", dst, dst)
	if up.User != nil {
		p, _ := up.User.Password()
		cred := base64.StdEncoding.EncodeToString([]byte(up.User.Username() + ":" + p))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", cred)
	}
	b.WriteString("\r\n")
	if _, err := c.Write([]byte(b.String())); err != nil {
		c.Close()
		return nil, err
	}
	// A CONNECT response is followed by nothing until the tunnel carries data,
	// so the buffered reader never holds bytes the relay would miss.
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil {
		c.Close()
		return nil, err
	}
	if resp.Body != nil {
		resp.Body.Close()
	}
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, fmt.Errorf("proxy CONNECT %s: %s", dst, resp.Status)
	}
	return c, nil
}

// countReader tallies the bytes pulled from a connection.
type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// relayPair copies bytes both ways until either side finishes, then closes both
// connections so the other copy unblocks, and reports per-direction byte counts.
func relayPair(client, target net.Conn) (up, down int64) {
	c2s := &countReader{r: client}
	s2c := &countReader{r: target}
	var wg sync.WaitGroup
	wg.Add(2)
	done := make(chan struct{}, 2)
	go func() {
		defer wg.Done()
		io.Copy(target, c2s)
		done <- struct{}{}
	}()
	go func() {
		defer wg.Done()
		io.Copy(client, s2c)
		done <- struct{}{}
	}()
	<-done
	client.Close()
	target.Close()
	wg.Wait()
	return c2s.n, s2c.n
}

// ---------------------------------------------------------------------------
// UDP ASSOCIATE (RFC 1928 §7). tun2socks pushes the exec UID's datagrams — DNS
// above all — through the same global egress proxy the TCP path uses. The TCP
// connection stays open as the association's control channel; a separate UDP
// relay socket is bound and its address handed back to the client.
// ---------------------------------------------------------------------------

// udpUpstream is one resolved UDP target. Write encodes the payload (a SOCKS5
// upstream prepends a header naming the real destination) and sends it to
// writeTo; Read pulls the target's reply off the underlying socket.
type udpUpstream struct {
	conn     net.PacketConn
	writeTo  net.Addr
	encode   func([]byte) []byte
	closeTCP func()
}

func (u *udpUpstream) Write(p []byte) (int, error) {
	if u.encode != nil {
		p = u.encode(p)
	}
	return u.conn.WriteTo(p, u.writeTo)
}

func (u *udpUpstream) Read(p []byte) (int, error) {
	n, _, err := u.conn.ReadFrom(p)
	return n, err
}

func (u *udpUpstream) SetReadDeadline(t time.Time) error { return u.conn.SetReadDeadline(t) }

func (u *udpUpstream) Close() error {
	u.conn.Close()
	if u.closeTCP != nil {
		u.closeTCP()
	}
	return nil
}

// relayUDP serves a UDP ASSOCIATE. Each inbound datagram carries a SOCKS5 UDP
// header naming its real target; the reply goes back to the client as a plain
// datagram from the relay socket. Closing the TCP connection ends the association.
func (s *SocksServer) relayUDP(c net.Conn, start time.Time) {
	// Bind the relay on the same local IP the client used to reach the TCP
	// server: that is the address the client can actually send datagrams to. A
	// wildcard 0.0.0.0 bind would hand back 0.0.0.0, which is not a usable
	// destination; fall back to loopback only for a wildcard client connection.
	relayIP := net.IPv4(127, 0, 0, 1)
	if tcpAddr, ok := c.LocalAddr().(*net.TCPAddr); ok && tcpAddr.IP != nil && !tcpAddr.IP.IsUnspecified() {
		relayIP = tcpAddr.IP
	}
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: relayIP, Port: 0})
	if err != nil {
		log.Printf("[socks5] udp listen failed: %v", err)
		return
	}
	defer relay.Close()
	udpAddr, ok := relay.LocalAddr().(*net.UDPAddr)
	if !ok {
		log.Printf("[socks5] udp unexpected local addr %T", relay.LocalAddr())
		return
	}
	if err := writeSocksReplyUDP(c, udpAddr); err != nil {
		log.Printf("[socks5] udp reply failed: %v", err)
		return
	}
	c.SetDeadline(time.Time{})

	// The association lives as long as the TCP connection: when the client drops
	// it, close the relay socket to unblock the read loop below.
	go func() {
		b := make([]byte, 16)
		for {
			if _, err := c.Read(b); err != nil {
				relay.Close()
				return
			}
		}
	}()

	var dgrams int64
	buf := make([]byte, 65535)
	for {
		n, src, err := relay.ReadFromUDP(buf)
		if err != nil {
			break
		}
		dgrams++
		target, data, err := parseSocksUDPHeader(buf[:n])
		if err != nil {
			log.Printf("[socks5] udp bad header: %v", err)
			continue
		}
		up, err := s.dialUDP(target)
		if err != nil {
			log.Printf("[socks5] udp dial %s failed: %v", target, err)
			continue
		}
		if _, err := up.Write(data); err != nil {
			log.Printf("[socks5] udp send to %s failed: %v", target, err)
			up.Close()
			continue
		}
		// Bound the wait so an unresponsive target (a UDP scan hitting a closed
		// port) does not stall the whole association.
		_ = up.SetReadDeadline(time.Now().Add(3 * time.Second))
		rbuf := make([]byte, 65535)
		if rn, rerr := up.Read(rbuf); rerr == nil {
			if _, werr := relay.WriteToUDP(rbuf[:rn], src); werr != nil {
				up.Close()
				break
			}
		}
		up.Close()
	}
	log.Printf("[socks5] udp association from %s: %d datagrams (%s)", c.RemoteAddr(), dgrams, time.Since(start).Round(time.Millisecond))
}

// dialUDP resolves a UDP destination. A socks5 global proxy is used via a UDP
// ASSOCIATE with it; http/https proxies have no standard UDP path, so those (and
// the no-proxy case) dial direct.
func (s *SocksServer) dialUDP(dst string) (*udpUpstream, error) {
	up := s.upstreamURL()
	if up != nil && up.Scheme == "socks5" {
		return s.dialUDPSOCKS(up, dst)
	}
	ua, err := net.ResolveUDPAddr("udp", dst)
	if err != nil {
		return nil, err
	}
	// ListenUDP (unconnected) so WriteTo works; a DialUDP connection would reject
	// WriteTo with "use of WriteTo with pre-connected connection".
	c, err := net.ListenUDP("udp", nil)
	if err != nil {
		return nil, err
	}
	return &udpUpstream{conn: c, writeTo: ua}, nil
}

// dialUDPSOCKS opens a SOCKS5 UDP ASSOCIATE with the upstream proxy and returns
// a udpUpstream that wraps each datagram in the SOCKS5 UDP prefix.
func (s *SocksServer) dialUDPSOCKS(up *url.URL, dst string) (*udpUpstream, error) {
	tcp, err := net.DialTimeout("tcp", up.Host, socksHandshakeTimeout)
	if err != nil {
		return nil, err
	}
	closeTCP := func() { tcp.Close() }
	if err := socksGreeting(tcp); err != nil {
		closeTCP()
		return nil, err
	}
	// UDP ASSOCIATE request: VER | CMD=3 | RSV | ATYP=IPv4 | BND.ADDR=0.0.0.0 | BND.PORT=0.
	if _, err := tcp.Write([]byte{socksVer, cmdUDPAssoc, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		closeTCP()
		return nil, err
	}
	var rh [4]byte
	if _, err := io.ReadFull(tcp, rh[:]); err != nil {
		closeTCP()
		return nil, err
	}
	if rh[1] != repSucceeded {
		closeTCP()
		return nil, fmt.Errorf("udp associate: reply code %d", rh[1])
	}
	relayHost, relayPort, err := readSocksAddr(tcp, rh[3])
	if err != nil {
		closeTCP()
		return nil, err
	}
	relayAddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(relayHost, strconv.Itoa(int(relayPort))))
	if err != nil {
		closeTCP()
		return nil, err
	}
	udp, err := net.ListenUDP("udp", nil)
	if err != nil {
		closeTCP()
		return nil, err
	}
	return &udpUpstream{
		conn:     udp,
		writeTo:  relayAddr,
		encode:   func(data []byte) []byte { return socksUDPHeader(dst, data) },
		closeTCP: closeTCP,
	}, nil
}

// socksUDPHeader builds the client→relay SOCKS5 UDP prefix: RSV(2) | FRAG(1) |
// ATYP | DST.ADDR | DST.PORT, followed by the payload.
func socksUDPHeader(dst string, data []byte) []byte {
	host, portStr, err := net.SplitHostPort(dst)
	if err != nil {
		host, portStr = dst, "0"
	}
	port, _ := strconv.Atoi(portStr)
	var out []byte
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = []byte{0, 0, 0, atypIPv4}
			out = append(out, ip4...)
		} else {
			out = append(out, 0, 0, 0, atypIPv6)
			out = append(out, ip.To16()...)
		}
	} else {
		out = []byte{0, 0, 0, atypDomain, byte(len(host))}
		out = append(out, host...)
	}
	out = append(out, byte(port>>8), byte(port&0xff))
	return append(out, data...)
}

// parseSocksUDPHeader strips the client→relay SOCKS5 UDP prefix and returns the
// real target plus the payload.
func parseSocksUDPHeader(buf []byte) (string, []byte, error) {
	if len(buf) < 4 {
		return "", nil, errors.New("udp datagram too short")
	}
	off := 4
	var host string
	switch buf[3] {
	case atypIPv4:
		if len(buf) < off+4+2 {
			return "", nil, errors.New("ipv4 udp too short")
		}
		host = net.IP(buf[off : off+4]).String()
		off += 4
	case atypDomain:
		if len(buf) < off+1 {
			return "", nil, errors.New("domain udp too short")
		}
		l := int(buf[off])
		off++
		if len(buf) < off+l+2 {
			return "", nil, errors.New("domain udp too short")
		}
		host = string(buf[off : off+l])
		off += l
	case atypIPv6:
		if len(buf) < off+16+2 {
			return "", nil, errors.New("ipv6 udp too short")
		}
		host = net.IP(buf[off : off+16]).String()
		off += 16
	default:
		return "", nil, fmt.Errorf("unsupported udp address type 0x%02x", buf[3])
	}
	if len(buf) < off+2 {
		return "", nil, errors.New("udp port missing")
	}
	port := binary.BigEndian.Uint16(buf[off : off+2])
	return net.JoinHostPort(host, strconv.Itoa(int(port))), buf[off+2:], nil
}

// writeSocksReplyUDP sends the UDP ASSOCIATE reply carrying the bound relay
// address the client must send its datagrams to.
func writeSocksReplyUDP(c net.Conn, addr *net.UDPAddr) error {
	var atyp byte
	var ab []byte
	if ip4 := addr.IP.To4(); ip4 != nil {
		atyp = atypIPv4
		ab = ip4
	} else {
		atyp = atypIPv6
		ab = addr.IP.To16()
	}
	out := make([]byte, 0, 4+len(ab)+2)
	out = append(out, socksVer, repSucceeded, 0x00, atyp)
	out = append(out, ab...)
	out = append(out, byte(addr.Port>>8), byte(addr.Port&0xff))
	_, err := c.Write(out)
	return err
}