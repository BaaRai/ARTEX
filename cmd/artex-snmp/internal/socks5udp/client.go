// Package socks5udp is a SOCKS5 UDP ASSOCIATE client that presents a
// re-associating net.Conn bound to one UDP target. It depends only on the Go
// standard library so the SNMP layer on top of it stays swappable.
package socks5udp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

const (
	socksVersion       = 0x05
	socksCmdAssociate  = 0x03
	socksAtypIPv4      = 0x01
	socksAtypDomain    = 0x03
	socksAtypIPv6      = 0x04
	handshakeTimeout   = 10 * time.Second
	maxReassociations  = 3
	maxDatagramBytes   = 65535
	udpHeaderMinLength = 10
)

// association is one SOCKS5 UDP association: the TCP control conn that keeps
// it alive plus the local UDP socket connected to the relay.
type association struct {
	control   net.Conn
	udp       *net.UDPConn
	dead      chan struct{}
	closeOnce sync.Once
}

// shutdown releases the control conn and UDP socket and marks the
// association dead. Safe to call repeatedly.
func (a *association) shutdown() {
	a.closeOnce.Do(func() {
		close(a.dead)
		_ = a.control.Close()
		_ = a.udp.Close()
	})
}

func (a *association) isDead() bool {
	select {
	case <-a.dead:
		return true
	default:
		return false
	}
}

// Conn is a net.Conn that tunnels datagrams to one target through a SOCKS5
// UDP relay and transparently re-associates when the relay drops the
// association.
type Conn struct {
	proxyAddr  string
	targetHost string
	targetPort int
	header     []byte

	// assocMu serializes handshakes; it is never taken by Close or the
	// deadline setters, so they cannot stall behind a handshake.
	assocMu sync.Mutex
	// closing is closed by Close to abort an in-flight handshake.
	closing      chan struct{}
	associations atomic.Int64

	mu            sync.Mutex
	current       *association
	closed        bool
	readDeadline  time.Time
	writeDeadline time.Time

	// readBuf is reused across Read calls so a long walk does not allocate a
	// 64 KiB datagram buffer per response. Read is single-reader (the SNMP
	// layer never reads concurrently), so no lock guards it.
	readBuf []byte
}

type targetAddr string

func (a targetAddr) Network() string { return "udp" }
func (a targetAddr) String() string  { return string(a) }

// Dial associates with the SOCKS5 proxy at proxyAddr and returns a net.Conn
// whose Write/Read exchange datagrams with target ("host:port") via the relay.
func Dial(ctx context.Context, proxyAddr string, target string) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(proxyAddr); err != nil {
		return nil, fmt.Errorf("socks5udp: invalid proxy address %q: %w", proxyAddr, err)
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("socks5udp: invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("socks5udp: invalid target port in %q", target)
	}
	header, err := buildHeader(host, port)
	if err != nil {
		return nil, err
	}
	conn := &Conn{proxyAddr: proxyAddr, targetHost: host, targetPort: port, header: header, closing: make(chan struct{}), readBuf: make([]byte, maxDatagramBytes)}
	if _, err := conn.snapshot(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// buildHeader returns the c2s SOCKS5 UDP header for the target.
func buildHeader(host string, port int) ([]byte, error) {
	header := []byte{0x00, 0x00, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return nil, errors.New("socks5udp: IPv6 targets are not supported by the relay")
		}
		header = append(header, socksAtypIPv4)
		header = append(header, ip4...)
	} else {
		if host == "" || len(host) > 255 {
			return nil, fmt.Errorf("socks5udp: invalid target host %q", host)
		}
		header = append(header, socksAtypDomain, byte(len(host)))
		header = append(header, host...)
	}
	return binary.BigEndian.AppendUint16(header, uint16(port)), nil
}

// watchControl shuts the association down when the relay closes the control
// conn, which also unblocks any reader on the UDP socket.
func watchControl(assoc *association) {
	var discard [64]byte
	for {
		if _, err := assoc.control.Read(discard[:]); err != nil {
			assoc.shutdown()
			return
		}
	}
}

// handshake runs greeting + UDP ASSOCIATE and opens the UDP socket.
func handshake(ctx context.Context, proxyAddr string) (*association, error) {
	var dialer net.Dialer
	control, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5udp: dial proxy: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(deadline)
	}
	// Abort a stuck handshake when ctx is cancelled.
	stop := context.AfterFunc(ctx, func() { _ = control.Close() })
	defer stop()

	fail := func(err error) (*association, error) {
		_ = control.Close()
		return nil, err
	}

	if _, err := control.Write([]byte{socksVersion, 0x01, 0x00}); err != nil {
		return fail(fmt.Errorf("socks5udp: greeting: %w", err))
	}
	greeting := make([]byte, 2)
	if _, err := io.ReadFull(control, greeting); err != nil {
		return fail(fmt.Errorf("socks5udp: greeting reply: %w", err))
	}
	if greeting[0] != socksVersion || greeting[1] != 0x00 {
		return fail(fmt.Errorf("socks5udp: proxy refused no-auth method: %v", greeting))
	}
	request := []byte{socksVersion, socksCmdAssociate, 0x00, socksAtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := control.Write(request); err != nil {
		return fail(fmt.Errorf("socks5udp: associate request: %w", err))
	}
	reply := make([]byte, 10)
	if _, err := io.ReadFull(control, reply); err != nil {
		return fail(fmt.Errorf("socks5udp: associate reply: %w", err))
	}
	if reply[0] != socksVersion || reply[3] != socksAtypIPv4 {
		return fail(fmt.Errorf("socks5udp: malformed associate reply: %v", reply))
	}
	if reply[1] != 0x00 {
		return fail(fmt.Errorf("socks5udp: associate rejected, reply code 0x%02x", reply[1]))
	}

	relayIP := net.IP(append([]byte(nil), reply[4:8]...))
	relayPort := int(binary.BigEndian.Uint16(reply[8:10]))
	if relayIP.IsUnspecified() {
		if remote, ok := control.RemoteAddr().(*net.TCPAddr); ok {
			relayIP = remote.IP
		}
	}
	var localIP net.IP
	if local, ok := control.LocalAddr().(*net.TCPAddr); ok {
		localIP = local.IP
	}
	udp, err := net.DialUDP("udp", &net.UDPAddr{IP: localIP}, &net.UDPAddr{IP: relayIP, Port: relayPort})
	if err != nil {
		return fail(fmt.Errorf("socks5udp: open udp socket: %w", err))
	}
	_ = control.SetDeadline(time.Time{})
	return &association{control: control, udp: udp, dead: make(chan struct{})}, nil
}

// snapshot returns a live association, re-associating if needed. The
// handshake runs outside c.mu; c.mu is held only to read and swap state, so
// Close and the deadline setters never wait on the network.
func (c *Conn) snapshot(ctx context.Context) (*association, error) {
	c.assocMu.Lock()
	defer c.assocMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	old := c.current
	if old != nil && !old.isDead() {
		c.mu.Unlock()
		return old, nil
	}
	c.current = nil
	c.mu.Unlock()
	if old != nil {
		old.shutdown()
	}

	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
	}
	ctx, cancelOnClose := context.WithCancel(ctx)
	defer cancelOnClose()
	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-c.closing:
			cancelOnClose()
		case <-stopWatch:
		}
	}()

	assoc, err := handshake(ctx, c.proxyAddr)
	if err != nil {
		select {
		case <-c.closing:
			return nil, net.ErrClosed
		default:
		}
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		assoc.shutdown()
		return nil, net.ErrClosed
	}
	if !c.readDeadline.IsZero() {
		_ = assoc.udp.SetReadDeadline(c.readDeadline)
	}
	if !c.writeDeadline.IsZero() {
		_ = assoc.udp.SetWriteDeadline(c.writeDeadline)
	}
	c.current = assoc
	c.associations.Add(1)
	go watchControl(assoc)
	return assoc, nil
}

// Write sends p to the target through the relay.
func (c *Conn) Write(p []byte) (int, error) {
	c.mu.Lock()
	deadline := c.writeDeadline
	c.mu.Unlock()
	ctx, cancel := deadlineContext(deadline)
	defer cancel()

	packet := append(append(make([]byte, 0, len(c.header)+len(p)), c.header...), p...)
	var lastErr error
	for attempt := 0; attempt < maxReassociations; attempt++ {
		assoc, err := c.snapshot(ctx)
		if err != nil {
			return 0, err
		}
		if _, err := assoc.udp.Write(packet); err != nil {
			if isTimeout(err) {
				return 0, err
			}
			assoc.shutdown()
			lastErr = err
			continue
		}
		return len(p), nil
	}
	return 0, fmt.Errorf("socks5udp: write failed after re-association: %w", lastErr)
}

// Read returns the payload of the next relay datagram.
func (c *Conn) Read(p []byte) (int, error) {
	buf := c.readBuf
	var lastErr error
	for attempt := 0; attempt < maxReassociations; attempt++ {
		c.mu.Lock()
		deadline := c.readDeadline
		c.mu.Unlock()
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		ctx, cancel := deadlineContext(deadline)
		assoc, err := c.snapshot(ctx)
		cancel()
		if err != nil {
			return 0, err
		}
		for {
			n, err := assoc.udp.Read(buf)
			if err != nil {
				if isTimeout(err) {
					return 0, err
				}
				lastErr = err
				assoc.shutdown()
				break
			}
			payload, ok := parseReply(buf[:n])
			if !ok {
				continue
			}
			return copy(p, payload), nil
		}
		c.mu.Lock()
		closed := c.closed
		c.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
	}
	return 0, fmt.Errorf("socks5udp: read failed after re-association: %w", lastErr)
}

// parseReply validates an s2c SOCKS5 UDP datagram and returns its payload.
func parseReply(packet []byte) ([]byte, bool) {
	if len(packet) < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
		return nil, false
	}
	var headerLength int
	switch packet[3] {
	case socksAtypIPv4:
		headerLength = udpHeaderMinLength
	case socksAtypIPv6:
		headerLength = 22
	case socksAtypDomain:
		if len(packet) < 5 {
			return nil, false
		}
		headerLength = 4 + 1 + int(packet[4]) + 2
	default:
		return nil, false
	}
	if len(packet) < headerLength {
		return nil, false
	}
	return packet[headerLength:], true
}

// Close releases the association and makes further I/O fail.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	close(c.closing)
	if c.current != nil {
		c.current.shutdown()
		c.current = nil
	}
	return nil
}

// LocalAddr is the local UDP address of the current association.
func (c *Conn) LocalAddr() net.Addr {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.current != nil {
		return c.current.udp.LocalAddr()
	}
	return &net.UDPAddr{}
}

// RemoteAddr is the target the conn is bound to.
func (c *Conn) RemoteAddr() net.Addr {
	return targetAddr(net.JoinHostPort(c.targetHost, strconv.Itoa(c.targetPort)))
}

// SetDeadline sets both read and write deadlines.
func (c *Conn) SetDeadline(deadline time.Time) error {
	if err := c.SetReadDeadline(deadline); err != nil {
		return err
	}
	return c.SetWriteDeadline(deadline)
}

// SetReadDeadline applies to the current and any future UDP socket.
func (c *Conn) SetReadDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = deadline
	if c.current != nil {
		return c.current.udp.SetReadDeadline(deadline)
	}
	return nil
}

// SetWriteDeadline applies to the current and any future UDP socket.
func (c *Conn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = deadline
	if c.current != nil {
		return c.current.udp.SetWriteDeadline(deadline)
	}
	return nil
}

func deadlineContext(deadline time.Time) (context.Context, context.CancelFunc) {
	if deadline.IsZero() {
		return context.WithCancel(context.Background())
	}
	return context.WithDeadline(context.Background(), deadline)
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}
