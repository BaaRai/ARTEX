// Package routetest lets tests of other packages run on the route "vpn", with a
// SOCKS5 server on loopback in the place of artex-vpn.
package routetest

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

// Token is the token of every VPN of this package.
const Token = "routetest-token-0123456789-0123456789"

// VPN stands for artex-vpn.
type VPN struct {
	Socks *url.URL

	mu      sync.Mutex
	hosts   map[string]string
	open    map[string]string
	targets []string
	lookups []string
}

// Start serves a VPN until the test ends. The test is then on the direct route
// again.
func Start(t testing.TB) *VPN {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		egressroute.Set(egressroute.Route{})
		ln.Close()
	})
	v := &VPN{Socks: vpnapi.SocksURL(ln.Addr().String(), Token), hosts: map[string]string{}, open: map[string]string{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go v.serve(c)
		}
	}()
	return v
}

// Use puts the process on the route "vpn".
func (v *VPN) Use(llm, services bool) {
	egressroute.Set(egressroute.Route{VPN: true, Socks: v.Socks, LLM: llm, Services: services})
}

// Host makes the DNS of the VPN answer ip for name.
func (v *VPN) Host(name, ip string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.hosts[name] = ip
}

// Open makes the VPN connect to the local address to when asked for target,
// host:port. Every other target is refused.
func (v *VPN) Open(target, to string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.open[target] = to
}

// Targets returns the targets the VPN was asked for.
func (v *VPN) Targets() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.targets)
}

// Lookups returns the names the DNS of the VPN was asked for, one per question.
func (v *VPN) Lookups() []string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Clone(v.lookups)
}

// LocalDNS replaces net.DefaultResolver until the test ends with one that answers
// nothing. It returns the count of questions.
func LocalDNS(t testing.TB) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	prev := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = prev })
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		n.Add(1)
		return nil, errors.New("the local DNS was asked")
	}}
	return &n
}

// LocalHost makes net.DefaultResolver answer ip for name, and nothing else, until
// the test ends.
func LocalHost(t testing.TB, name, ip string) {
	t.Helper()
	dns := Start(t)
	dns.Host(name, ip)
	prev := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = prev })
	net.DefaultResolver = vpnapi.Resolver(dns.Socks)
}

func (v *VPN) serve(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return make([]byte, n)
		}
		return b
	}
	field := func() string { return string(read(int(read(1)[0]))) }
	read(int(read(2)[1]))
	_, _ = c.Write([]byte{5, 2})
	read(1)
	if user, pass := field(), field(); user != vpnapi.SocksUser || pass != Token {
		_, _ = c.Write([]byte{1, 1})
		return
	}
	_, _ = c.Write([]byte{1, 0})
	var host string
	switch read(4)[3] {
	case 1:
		host = net.IP(read(4)).String()
	case 3:
		host = field()
	case 4:
		host = net.IP(read(16)).String()
	default:
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(read(2)))))
	reply := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if target == vpnapi.DNSHost+":53" {
		reply(0)
		v.serveDNS(c)
		return
	}
	v.mu.Lock()
	v.targets = append(v.targets, target)
	to := v.open[target]
	v.mu.Unlock()
	if to == "" {
		reply(5)
		return
	}
	up, err := net.Dial("tcp", to)
	if err != nil {
		reply(5)
		return
	}
	defer up.Close()
	reply(0)
	_ = c.SetDeadline(time.Time{})
	go func() {
		_, _ = io.Copy(up, c)
		_ = up.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(c, up)
}

func (v *VPN) serveDNS(c net.Conn) {
	conn := &dns.Conn{Conn: c}
	for {
		q, err := conn.ReadMsg()
		if err != nil {
			return
		}
		name := q.Question[0].Name
		v.mu.Lock()
		v.lookups = append(v.lookups, name)
		ip := v.hosts[strings.TrimSuffix(name, ".")]
		v.mu.Unlock()
		r := new(dns.Msg).SetReply(q)
		record := ""
		switch parsed := net.ParseIP(ip); {
		case parsed == nil:
			r.Rcode = dns.RcodeNameError
		case parsed.To4() != nil && q.Question[0].Qtype == dns.TypeA:
			record = " 60 IN A "
		case parsed.To4() == nil && q.Question[0].Qtype == dns.TypeAAAA:
			record = " 60 IN AAAA "
		}
		if record != "" {
			rr, err := dns.NewRR(name + record + ip)
			if err != nil {
				return
			}
			r.Answer = []dns.RR{rr}
		}
		if conn.WriteMsg(r) != nil {
			return
		}
	}
}
