package vpn

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/internal/proxyguard"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

const (
	handshakeTimeout = 10 * time.Second
	// maxHandshakes bounds the clients that have not sent their request yet, so
	// that they cannot use up the relays.
	maxHandshakes = 1024
)

// SOCKS5 (RFC 1928 and 1929).
const (
	socksVersion     = 5
	socksAuthVersion = 1
	socksPassword    = 2
	socksNoMethod    = 0xff
	socksConnect     = 1
	socksIPv4        = 1
	socksDomain      = 3
	socksIPv6        = 4
)

type socksReply byte

const (
	replyOK          socksReply = 0
	replyFailure     socksReply = 1
	replyBlocked     socksReply = 2
	replyUnreachable socksReply = 4
	replyRefused     socksReply = 5
	replyCommand     socksReply = 7
	replyAddress     socksReply = 8
)

var errSOCKS = errors.New("invalid SOCKS request")

// ServeSOCKS serves SOCKS5 on ln until ctx ends. It takes only CONNECT, and only
// from clients that log in as vpnapi.SocksUser with the token. Everything is
// dialled by m, so it fails unless the tunnel is connected.
func ServeSOCKS(ctx context.Context, ln net.Listener, token string, m *Manager) error {
	s := &socksServer{manager: m, user: sha256.Sum256([]byte(vpnapi.SocksUser)), token: sha256.Sum256([]byte(token))}
	var clients sync.WaitGroup
	defer clients.Wait()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var netErr net.Error
			if errors.As(err, &netErr) && !errors.Is(err, net.ErrClosed) {
				// Such as too many open files: existing relays go on.
				select {
				case <-time.After(100 * time.Millisecond):
				case <-ctx.Done():
				}
				continue
			}
			return err
		}
		release, ok := s.handshakes.Acquire(maxHandshakes)
		if !ok {
			conn.Close()
			continue
		}
		clients.Go(func() {
			defer release()
			defer conn.Close()
			defer context.AfterFunc(ctx, func() { conn.Close() })()
			s.serve(ctx, conn, release)
		})
	}
}

type socksServer struct {
	manager     *Manager
	user, token [sha256.Size]byte
	handshakes  proxyguard.Slots
	relays      proxyguard.Slots
}

// serve handles one client. It calls handshakeDone once the request is read.
func (s *socksServer) serve(ctx context.Context, conn net.Conn, handshakeDone func()) {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	host, port, reply, err := s.handshake(conn)
	if err != nil {
		return
	}
	release, ok := s.relays.Acquire(proxyguard.MaxOpen)
	if ok {
		defer release()
	} else if reply == replyOK {
		reply = replyFailure
	}
	handshakeDone()
	if reply != replyOK {
		_ = writeReply(conn, reply)
		return
	}

	if strings.EqualFold(strings.TrimSuffix(host, "."), vpnapi.DNSHost) {
		l := s.manager.current()
		if l == nil || port != dnsPort {
			_ = writeReply(conn, replyBlocked)
			return
		}
		if writeReply(conn, replyOK) == nil {
			l.serveDNS(ctx, conn)
		}
		return
	}

	remote, err := s.manager.Dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
	if err != nil {
		_ = writeReply(conn, replyFor(err))
		return
	}
	defer remote.Close()
	// A client that has closed its half no longer ends the relay.
	defer context.AfterFunc(ctx, func() { remote.Close() })()
	if writeReply(conn, replyOK) != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	relay(conn, remote)
}

// handshake reads the client up to its request. An error means that nothing
// more may be sent to it; a reply other than replyOK refuses the request.
func (s *socksServer) handshake(conn net.Conn) (host string, port uint16, reply socksReply, err error) {
	fail := func(err error) (string, uint16, socksReply, error) { return "", 0, replyFailure, err }
	var buf [256]byte
	read := func(n int) ([]byte, error) {
		_, err := io.ReadFull(conn, buf[:n])
		return buf[:n], err
	}

	head, err := read(2)
	if err != nil || head[0] != socksVersion {
		return fail(errSOCKS)
	}
	methods, err := read(int(head[1]))
	if err != nil {
		return fail(err)
	}
	if !slices.Contains(methods, socksPassword) {
		_, _ = conn.Write([]byte{socksVersion, socksNoMethod})
		return fail(errSOCKS)
	}
	if _, err := conn.Write([]byte{socksVersion, socksPassword}); err != nil {
		return fail(err)
	}

	head, err = read(2)
	if err != nil || head[0] != socksAuthVersion {
		return fail(errSOCKS)
	}
	user, err := read(int(head[1]))
	if err != nil {
		return fail(err)
	}
	userSum := sha256.Sum256(user)
	if head, err = read(1); err != nil {
		return fail(err)
	}
	password, err := read(int(head[0]))
	if err != nil {
		return fail(err)
	}
	tokenSum := sha256.Sum256(password)
	// Digests have one length, so the time tells nothing about the token.
	if subtle.ConstantTimeCompare(userSum[:], s.user[:])&subtle.ConstantTimeCompare(tokenSum[:], s.token[:]) != 1 {
		_, _ = conn.Write([]byte{socksAuthVersion, 1})
		return fail(errSOCKS)
	}
	if _, err := conn.Write([]byte{socksAuthVersion, 0}); err != nil {
		return fail(err)
	}

	head, err = read(4)
	if err != nil || head[0] != socksVersion {
		return fail(errSOCKS)
	}
	command, addrType := head[1], head[3]
	switch addrType {
	case socksIPv4, socksIPv6:
		size := 4
		if addrType == socksIPv6 {
			size = 16
		}
		raw, err := read(size)
		if err != nil {
			return fail(err)
		}
		ip, _ := netip.AddrFromSlice(raw)
		host = ip.String()
	case socksDomain:
		if head, err = read(1); err != nil {
			return fail(err)
		}
		name, err := read(int(head[0]))
		if err != nil {
			return fail(err)
		}
		host = string(name)
	default:
		return "", 0, replyAddress, nil
	}
	raw, err := read(2)
	if err != nil {
		return fail(err)
	}
	port = binary.BigEndian.Uint16(raw)
	if command != socksConnect {
		return "", 0, replyCommand, nil
	}
	return host, port, replyOK, nil
}

// writeReply answers the request. The bound address is left empty: clients of
// CONNECT have no use for it.
func writeReply(conn net.Conn, reply socksReply) error {
	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	_, err := conn.Write([]byte{socksVersion, byte(reply), 0, socksIPv4, 0, 0, 0, 0, 0, 0})
	return err
}

func replyFor(err error) socksReply {
	switch {
	case errors.Is(err, ErrBlocked):
		return replyBlocked
	case errors.Is(err, syscall.ECONNREFUSED):
		return replyRefused
	case errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, errNoSuchHost):
		return replyUnreachable
	}
	return replyFailure
}

// relay copies both ways until both directions have ended, one has failed or no
// byte has moved for proxyguard.IdleTimeout. The end of one direction is passed
// on and leaves the other open.
func relay(client, remote net.Conn) {
	closeBoth := func() {
		client.Close()
		remote.Close()
	}
	defer closeBoth()
	idle := proxyguard.WatchIdle(proxyguard.IdleTimeout, closeBoth)
	defer idle.Stop()
	copyHalf := func(dst, src net.Conn) {
		if _, err := io.Copy(dst, idle.Reader(src)); err != nil || closeWrite(dst) != nil {
			closeBoth()
		}
	}
	var halves sync.WaitGroup
	halves.Go(func() { copyHalf(remote, client) })
	halves.Go(func() { copyHalf(client, remote) })
	halves.Wait()
}
