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
// read HTTP_PROXY/HTTPS_PROXY — nmap and friends, reached through proxychains.
// Every connection is a plain TCP relay, so the value is routing control (a
// global egress proxy, per-connection logging), not HTTP recording: a raw
// socket carries no HTTP semantics for the recorder to parse.
//
// Only CONNECT is supported. BIND and UDP ASSOC answer "command not supported".
// A SYN scan (-sS) or UDP scan (-sU) never calls connect(), so no userspace
// proxy can intercept it — those need a TUN device (tun2socks), not SOCKS5.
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
	dst, err := s.handshake(c)
	if err != nil {
		log.Printf("[socks5] handshake from %s failed: %v", c.RemoteAddr(), err)
		return
	}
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
}

// handshake runs the greeting and request phases and returns the destination
// as host:port.
func (s *SocksServer) handshake(c net.Conn) (string, error) {
	// Greeting: VER | NMETHODS | METHODS.
	var gh [2]byte
	if _, err := io.ReadFull(c, gh[:]); err != nil {
		return "", err
	}
	if gh[0] != socksVer {
		return "", fmt.Errorf("unsupported SOCKS version %d", gh[0])
	}
	methods := make([]byte, gh[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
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
		return "", err
	}
	if chosen == authUserPass {
		// Sub-negotiation: 0x01 | ULEN | USER | PLEN | PASS. Any credentials pass.
		var sh [2]byte
		if _, err := io.ReadFull(c, sh[:]); err != nil {
			return "", err
		}
		if sh[0] != 0x01 {
			return "", fmt.Errorf("unexpected user/pass sub-negotiation version %d", sh[0])
		}
		if _, err := io.ReadFull(c, make([]byte, int(sh[1]))); err != nil {
			return "", err
		}
		var pl [1]byte
		if _, err := io.ReadFull(c, pl[:]); err != nil {
			return "", err
		}
		if _, err := io.ReadFull(c, make([]byte, int(pl[0]))); err != nil {
			return "", err
		}
		if _, err := c.Write([]byte{0x01, 0x00}); err != nil {
			return "", err
		}
	}
	// Request: VER | CMD | RSV | ATYP | DST.ADDR | DST.PORT.
	var rh [4]byte
	if _, err := io.ReadFull(c, rh[:]); err != nil {
		return "", err
	}
	if rh[0] != socksVer {
		return "", fmt.Errorf("unsupported SOCKS version %d in request", rh[0])
	}
	if rh[1] != cmdConnect {
		writeSocksReply(c, repCommandNotSupported)
		return "", fmt.Errorf("command %d (only CONNECT is supported)", rh[1])
	}
	host, port, err := readSocksAddr(c, rh[3])
	if err != nil {
		writeSocksReply(c, repAddressTypeNotSupport)
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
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
func (s *SocksServer) dialTarget(dst string) (net.Conn, error) {
	up := s.upstreamURL()
	if up == nil {
		return net.Dial("tcp", dst)
	}
	switch up.Scheme {
	case "socks5":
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