package vpn

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"
)

const (
	dnsPort = 53
	// maxQueryBytes bounds what a client may ask. An answer has at most the
	// 65535 bytes that its length prefix can express.
	maxQueryBytes = 4096
	maxAnswer     = 1<<16 - 1
	dnsHeader     = 12

	dnsUDPTimeout   = 3 * time.Second // then the query is repeated over TCP
	dnsTCPTimeout   = 5 * time.Second
	dnsIdleTimeout  = time.Minute // between two queries of a client
	dnsWriteTimeout = 10 * time.Second
)

var (
	errNoSuchHost = errors.New("no such host")
	errDNSMessage = errors.New("malformed DNS message")
	errDNSFailed  = errors.New("the VPN's DNS servers did not answer")
)

// serveDNS answers the length-prefixed queries on conn with the DNS servers of
// the VPN, one after the other, until the client leaves or the link closes.
func (l *link) serveDNS(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	if !l.track(conn) {
		return
	}
	defer l.forget(conn)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(dnsIdleTimeout))
		query, err := readDNS(conn, maxQueryBytes)
		if err != nil {
			return
		}
		question, ok := dnsQuestion(query)
		if !ok {
			return
		}
		answer, err := l.exchange(ctx, query)
		if err != nil {
			if l.isClosed() {
				return
			}
			answer = dnsServerFailure(query, question)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(dnsWriteTimeout))
		if writeDNS(conn, answer) != nil {
			return
		}
	}
}

// exchange asks the DNS servers of the VPN in turn, until one can answer. If none
// can, it returns the last refusal of a server, if there was one.
func (l *link) exchange(ctx context.Context, query []byte) ([]byte, error) {
	err := error(ErrBlocked)
	var refusal []byte
	for _, server := range l.dns {
		if !l.carries(server) {
			continue
		}
		var answer []byte
		answer, err = l.askUDP(ctx, server, query)
		if err != nil || dnsTruncated(answer) {
			answer, err = l.askTCP(ctx, server, query)
		}
		if err == nil {
			if !dnsRefusal(answer) {
				return answer, nil
			}
			refusal = answer
		}
		if ctx.Err() != nil {
			break
		}
	}
	switch {
	case refusal != nil:
		return refusal, nil
	case errors.Is(err, ErrBlocked):
		return nil, ErrBlocked
	}
	return nil, errDNSFailed
}

func (l *link) askUDP(ctx context.Context, server netip.Addr, query []byte) ([]byte, error) {
	conn, done, err := l.dialDNS(ctx, "udp", server, dnsUDPTimeout)
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, maxAnswer)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// Anything else is a late or forged datagram.
		if dnsAnswers(query, buf[:n]) {
			return buf[:n], nil
		}
	}
}

func (l *link) askTCP(ctx context.Context, server netip.Addr, query []byte) ([]byte, error) {
	conn, done, err := l.dialDNS(ctx, "tcp", server, dnsTCPTimeout)
	if err != nil {
		return nil, err
	}
	defer done()
	if err := writeDNS(conn, query); err != nil {
		return nil, err
	}
	answer, err := readDNS(conn, maxAnswer)
	if err != nil {
		return nil, err
	}
	if !dnsAnswers(query, answer) {
		return nil, errDNSMessage
	}
	return answer, nil
}

// dialDNS connects to a DNS server through the tunnel. The connection is closed
// by done, and earlier if ctx ends or timeout passes.
func (l *link) dialDNS(ctx context.Context, network string, server netip.Addr, timeout time.Duration) (conn net.Conn, done func(), err error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	conn, err = l.dialIP(ctx, network, server, dnsPort)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	context.AfterFunc(ctx, func() { conn.Close() })
	return conn, func() { conn.Close(); cancel() }, nil
}

// lookup returns the addresses of name, as the DNS servers of the VPN know it.
// The resolver and the hosts file of the container are never used.
func (l *link) lookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if !validName(name) {
		return nil, errNoSuchHost
	}
	types := []uint16{dns.TypeA}
	for _, own := range l.info.IPs {
		if own.Is6() {
			types = append(types, dns.TypeAAAA)
			break
		}
	}
	type result struct {
		ips []netip.Addr
		err error
	}
	results := make([]chan result, len(types))
	for i, t := range types {
		results[i] = make(chan result, 1)
		go func() {
			ips, err := l.lookupType(ctx, name, t)
			results[i] <- result{ips, err}
		}()
	}
	var ips []netip.Addr
	var first error
	for _, c := range results {
		r := <-c
		ips = append(ips, r.ips...)
		if first == nil {
			first = r.err
		}
	}
	switch {
	case len(ips) > 0:
		return ips, nil
	case first != nil:
		return nil, first
	}
	return nil, errNoSuchHost
}

func (l *link) lookupType(ctx context.Context, name string, qtype uint16) ([]netip.Addr, error) {
	query, err := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype).Pack()
	if err != nil {
		return nil, errNoSuchHost
	}
	raw, err := l.exchange(ctx, query)
	if err != nil {
		return nil, err
	}
	var answer dns.Msg
	if answer.Unpack(raw) != nil {
		return nil, errDNSMessage
	}
	switch answer.Rcode {
	case dns.RcodeSuccess:
	case dns.RcodeNameError:
		return nil, errNoSuchHost
	default:
		return nil, errDNSFailed
	}
	var ips []netip.Addr
	for _, rr := range answer.Answer {
		var raw net.IP
		switch rr := rr.(type) {
		case *dns.A:
			raw = rr.A
		case *dns.AAAA:
			raw = rr.AAAA
		}
		if ip, ok := netip.AddrFromSlice(raw); ok {
			ips = append(ips, ip.Unmap())
		}
	}
	return ips, nil
}

// validName reports whether name can be put in a query as it is: the DNS
// library reads a backslash as an escape.
func validName(name string) bool {
	if strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' || r == '\\' }) {
		return false
	}
	_, ok := dns.IsDomainName(name)
	return ok && strings.Trim(name, ".") != ""
}

func readDNS(r io.Reader, limit int) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(prefix[:]))
	if n < dnsHeader || n > limit {
		return nil, errDNSMessage
	}
	msg := make([]byte, n)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

// writeDNS sends prefix and message in one write, as some servers expect.
func writeDNS(w io.Writer, msg []byte) error {
	framed := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(msg)), uint16(len(msg)))
	_, err := w.Write(append(framed, msg...))
	return err
}

// dnsQuestion returns the question section of a query with exactly one
// question, which is all that servers support.
func dnsQuestion(msg []byte) ([]byte, bool) {
	if len(msg) < dnsHeader || msg[2]&0x80 != 0 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		return nil, false
	}
	at := dnsHeader
	for at < len(msg) && msg[at] != 0 {
		if msg[at] > 63 { // a compressed name has nothing to refer to here
			return nil, false
		}
		at += 1 + int(msg[at])
	}
	end := at + 5 // root label, type and class
	if end > len(msg) {
		return nil, false
	}
	return msg[dnsHeader:end], true
}

// dnsAnswers reports whether answer belongs to query: the same ID and question.
func dnsAnswers(query, answer []byte) bool {
	question, ok := dnsQuestion(query)
	if !ok || len(answer) < dnsHeader || !bytes.Equal(answer[:2], query[:2]) || answer[2]&0x80 == 0 {
		return false
	}
	if binary.BigEndian.Uint16(answer[4:]) == 0 {
		return answer[3]&0x0f != 0 // an error may come without the question
	}
	end := dnsHeader + len(question)
	return len(answer) >= end && bytes.EqualFold(answer[dnsHeader:end], question)
}

func dnsTruncated(answer []byte) bool { return answer[2]&0x02 != 0 }

// dnsRefusal reports whether the server could not or did not want to answer, so
// that another one may know more.
func dnsRefusal(answer []byte) bool {
	switch answer[3] & 0x0f {
	case dns.RcodeServerFailure, dns.RcodeNotImplemented, dns.RcodeRefused:
		return true
	}
	return false
}

// dnsServerFailure is the answer SERVFAIL to query.
func dnsServerFailure(query, question []byte) []byte {
	answer := append(bytes.Clone(query[:dnsHeader]), question...)
	answer[2] = answer[2]&0x79 | 0x80 // response, with the opcode and RD of the query
	answer[3] = 0x80 | dns.RcodeServerFailure
	clear(answer[6:dnsHeader]) // no records
	return answer
}
