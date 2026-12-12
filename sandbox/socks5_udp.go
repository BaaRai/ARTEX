package sandbox

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	udpAtypIPv4   byte = 0x01
	udpAtypDomain byte = 0x03

	udpReplySuccess        byte = 0x00
	udpReplyGeneralFailure byte = 0x01

	udpMaxDatagramSize = 65535
)

var (
	errSOCKS5UDPShortPacket     = errors.New("short SOCKS5 UDP packet")
	errSOCKS5UDPBadReserved     = errors.New("non-zero SOCKS5 UDP RSV field")
	errSOCKS5UDPFragmented      = errors.New("SOCKS5 UDP fragmentation (FRAG != 0) is not supported")
	errSOCKS5UDPUnsupportedAtyp = errors.New("unsupported SOCKS5 UDP address type (IPv4/domain only)")
	errSOCKS5UDPBadDestination  = errors.New("invalid SOCKS5 UDP destination address or port")
)

// UDPRelayConfig bounds and instruments one SOCKS5 UDP ASSOCIATE relay.
//
// Resolve is the scope gate: it is called for every client-to-server datagram
// BEFORE anything is forwarded, and an error (or a non-IPv4 result) drops the
// datagram. OnDatagram is called once per forwarded datagram, dir is "c2s" or
// "s2c".
//
// MaxConcurrent is carried for the caller, which owns the concurrency slot
// (HandleUDPAssociate serves exactly one association).
type UDPRelayConfig struct {
	MaxDatagrams  int
	MaxBytes      int64
	IdleTimeout   time.Duration
	MaxConcurrent int
	Resolve       func(ctx context.Context, host string, port int) (*net.UDPAddr, error)
	OnDatagram    func(host string, port int, dir string, size int)
}

// parseSOCKS5UDPHeader parses an RFC 1928 section 7 UDP request header.
// FRAG != 0 and IPv6 (ATYP 0x04) are rejected.
func parseSOCKS5UDPHeader(pkt []byte) (atyp byte, host string, port int, payload []byte, err error) {
	if len(pkt) < 4 {
		return 0, "", 0, nil, errSOCKS5UDPShortPacket
	}
	if pkt[0] != 0x00 || pkt[1] != 0x00 {
		return 0, "", 0, nil, errSOCKS5UDPBadReserved
	}
	if pkt[2] != 0x00 {
		return 0, "", 0, nil, errSOCKS5UDPFragmented
	}
	atyp = pkt[3]
	offset := 4
	switch atyp {
	case udpAtypIPv4:
		if len(pkt) < offset+4+2 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		ip := net.IPv4(pkt[offset], pkt[offset+1], pkt[offset+2], pkt[offset+3]).To4()
		if ip == nil || ip.IsUnspecified() {
			return atyp, "", 0, nil, errSOCKS5UDPBadDestination
		}
		host = ip.String()
		offset += 4
	case udpAtypDomain:
		if len(pkt) < offset+1 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		domainLen := int(pkt[offset])
		offset++
		if domainLen == 0 || len(pkt) < offset+domainLen+2 {
			return atyp, "", 0, nil, errSOCKS5UDPShortPacket
		}
		host = strings.TrimSpace(string(pkt[offset : offset+domainLen]))
		if host == "" {
			return atyp, "", 0, nil, errSOCKS5UDPBadDestination
		}
		offset += domainLen
	default:
		return atyp, "", 0, nil, errSOCKS5UDPUnsupportedAtyp
	}

	port = int(binary.BigEndian.Uint16(pkt[offset : offset+2]))
	offset += 2
	if port <= 0 {
		return atyp, "", 0, nil, errSOCKS5UDPBadDestination
	}
	return atyp, host, port, pkt[offset:], nil
}

// buildSOCKS5UDPPacket wraps an IPv4 upstream reply in an RFC 1928 section 7
// UDP header (RSV=0, FRAG=0, ATYP=IPv4).
func buildSOCKS5UDPPacket(srcIP net.IP, srcPort int, payload []byte) ([]byte, error) {
	ip4 := srcIP.To4()
	if ip4 == nil || srcPort <= 0 || srcPort > 65535 {
		return nil, errSOCKS5UDPBadDestination
	}
	packet := make([]byte, 10+len(payload))
	packet[3] = udpAtypIPv4
	copy(packet[4:8], ip4)
	binary.BigEndian.PutUint16(packet[8:10], uint16(srcPort))
	copy(packet[10:], payload)
	return packet, nil
}

// writeUDPAssociateReply writes the SOCKS5 reply with an IPv4 BND.ADDR/PORT.
func writeUDPAssociateReply(client net.Conn, reply byte, bind *net.UDPAddr) error {
	out := []byte{0x05, reply, 0x00, udpAtypIPv4, 0, 0, 0, 0, 0, 0}
	if bind != nil {
		if ip4 := bind.IP.To4(); ip4 != nil {
			copy(out[4:8], ip4)
		}
		binary.BigEndian.PutUint16(out[8:10], uint16(bind.Port))
	}
	_, err := client.Write(out)
	return err
}

// HandleUDPAssociate serves one SOCKS5 UDP ASSOCIATE on an already-negotiated
// control connection. It binds the client-facing and upstream UDP sockets,
// replies with BND.ADDR/PORT, then relays scope-gated datagrams until the
// control connection closes, the idle timer fires, the budget is exhausted or
// ctx is cancelled. It closes client before returning.
func HandleUDPAssociate(ctx context.Context, cfg UDPRelayConfig, client net.Conn, reqAtyp byte, reqHost string, reqPort int) {
	defer client.Close()
	if cfg.Resolve == nil {
		_ = writeUDPAssociateReply(client, udpReplyGeneralFailure, nil)
		return
	}

	bindIP := net.IPv4(127, 0, 0, 1)
	if localTCP, ok := client.LocalAddr().(*net.TCPAddr); ok && localTCP != nil {
		if ip4 := localTCP.IP.To4(); ip4 != nil && !ip4.IsUnspecified() {
			bindIP = ip4
		}
	}
	relayConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeUDPAssociateReply(client, udpReplyGeneralFailure, nil)
		return
	}
	defer relayConn.Close()

	upstreamConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		_ = writeUDPAssociateReply(client, udpReplyGeneralFailure, nil)
		return
	}
	defer upstreamConn.Close()

	_ = client.SetDeadline(time.Time{})
	if err := writeUDPAssociateReply(client, udpReplySuccess, relayConn.LocalAddr().(*net.UDPAddr)); err != nil {
		return
	}

	// Pin the client UDP source: the declared address when usable, otherwise
	// the TCP peer IP.
	var expectedClientIP net.IP
	expectedClientPort := 0
	if reqAtyp == udpAtypIPv4 {
		if ip := net.ParseIP(reqHost).To4(); ip != nil && !ip.IsUnspecified() {
			expectedClientIP = ip
		}
		if reqPort > 0 && reqPort <= 65535 {
			expectedClientPort = reqPort
		}
	}
	if expectedClientIP == nil {
		if remoteTCP, ok := client.RemoteAddr().(*net.TCPAddr); ok && remoteTCP != nil {
			expectedClientIP = remoteTCP.IP.To4()
		}
	}

	assocCtx, assocCancel := context.WithCancel(ctx)
	var closeOnce sync.Once
	closeAssociation := func() {
		closeOnce.Do(func() {
			assocCancel()
			_ = relayConn.Close()
			_ = upstreamConn.Close()
			_ = client.Close()
		})
	}
	defer closeAssociation()

	go func() {
		<-assocCtx.Done()
		closeAssociation()
	}()

	var idleTimer *time.Timer
	if cfg.IdleTimeout > 0 {
		idleTimer = time.AfterFunc(cfg.IdleTimeout, closeAssociation)
		defer idleTimer.Stop()
	}
	touchIdle := func() {
		if idleTimer != nil {
			idleTimer.Reset(cfg.IdleTimeout)
		}
	}
	onDatagram := func(host string, port int, dir string, size int) {
		if cfg.OnDatagram != nil {
			cfg.OnDatagram(host, port, dir, size)
		}
	}

	var (
		stateMu       sync.Mutex
		clientUDPAddr *net.UDPAddr
		allowedPeers  = map[string]string{} // resolved "ip:port" -> requested host
		datagramCount int
		byteCount     int64
	)

	consumeBudget := func(payloadLen int) bool {
		stateMu.Lock()
		defer stateMu.Unlock()
		if datagramCount+1 > cfg.MaxDatagrams || byteCount+int64(payloadLen) > cfg.MaxBytes {
			return false
		}
		datagramCount++
		byteCount += int64(payloadLen)
		return true
	}

	var wg sync.WaitGroup
	wg.Add(3)

	// Tie the association lifetime to the TCP control connection.
	go func() {
		defer wg.Done()
		var discard [64]byte
		for {
			if _, err := client.Read(discard[:]); err != nil {
				closeAssociation()
				return
			}
		}
	}()

	// Client -> upstream.
	go func() {
		defer wg.Done()
		buf := make([]byte, udpMaxDatagramSize)
		for {
			n, from, err := relayConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if !acceptClientUDPSource(from, expectedClientIP, expectedClientPort, &stateMu, &clientUDPAddr) {
				continue
			}
			_, dstHost, dstPort, payload, err := parseSOCKS5UDPHeader(buf[:n])
			if err != nil {
				continue
			}

			// Scope gate BEFORE forwarding: fail closed. payload aliases buf,
			// which is not reread until WriteToUDP (a synchronous copy into the
			// kernel) returns, so no defensive copy is needed here.
			dstAddr, err := cfg.Resolve(assocCtx, dstHost, dstPort)
			if err != nil || dstAddr == nil || dstAddr.IP.To4() == nil || dstAddr.Port <= 0 {
				continue
			}
			if !consumeBudget(len(payload)) {
				closeAssociation()
				return
			}
			stateMu.Lock()
			allowedPeers[dstAddr.String()] = dstHost
			stateMu.Unlock()

			if _, err := upstreamConn.WriteToUDP(payload, dstAddr); err != nil {
				if assocCtx.Err() != nil {
					return
				}
				continue
			}
			touchIdle()
			onDatagram(dstHost, dstPort, "c2s", len(payload))
		}
	}()

	// Upstream -> client.
	go func() {
		defer wg.Done()
		buf := make([]byte, udpMaxDatagramSize)
		for {
			n, from, err := upstreamConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			stateMu.Lock()
			originalHost, allowed := allowedPeers[from.String()]
			clientAddr := clientUDPAddr
			stateMu.Unlock()
			if !allowed || clientAddr == nil {
				continue
			}
			if !consumeBudget(n) {
				closeAssociation()
				return
			}
			// buildSOCKS5UDPPacket copies the payload into a fresh packet, so
			// buf[:n] can be passed directly without a defensive copy.
			wrapped, err := buildSOCKS5UDPPacket(from.IP, from.Port, buf[:n])
			if err != nil {
				continue
			}
			if _, err := relayConn.WriteToUDP(wrapped, clientAddr); err != nil {
				if assocCtx.Err() != nil {
					return
				}
				continue
			}
			touchIdle()
			onDatagram(originalHost, from.Port, "s2c", n)
		}
	}()

	wg.Wait()
}

func acceptClientUDPSource(from *net.UDPAddr, expectedIP net.IP, expectedPort int, mu *sync.Mutex, pinned **net.UDPAddr) bool {
	if from == nil || from.IP == nil {
		return false
	}
	fromIP4 := from.IP.To4()
	if fromIP4 == nil {
		return false
	}
	if expectedIP != nil && !fromIP4.Equal(expectedIP) {
		return false
	}
	if expectedPort > 0 && from.Port != expectedPort {
		return false
	}
	mu.Lock()
	defer mu.Unlock()
	if *pinned == nil {
		*pinned = &net.UDPAddr{IP: append(net.IP(nil), fromIP4...), Port: from.Port}
		return true
	}
	return (*pinned).IP.Equal(fromIP4) && (*pinned).Port == from.Port
}
