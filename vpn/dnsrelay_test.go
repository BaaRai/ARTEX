package vpn

import (
	"context"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/internal/vpnapi"
)

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// dnsServer answers each connection with answer. A nil message is no answer.
func dnsServer(t *testing.T, answer func(*dns.Msg) *dns.Msg) dialFunc {
	return func(_ context.Context, network, _ string) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			defer far.Close()
			for {
				var raw []byte
				var err error
				if network == "tcp" {
					raw, err = readDNS(far, maxAnswer)
				} else {
					raw = make([]byte, maxAnswer)
					var n int
					n, err = far.Read(raw)
					raw = raw[:n]
				}
				if err != nil {
					return
				}
				query := new(dns.Msg)
				if err := query.Unpack(raw); err != nil {
					t.Errorf("query: %v", err)
					return
				}
				reply := answer(query)
				if reply == nil {
					continue
				}
				packed, err := reply.Pack()
				if err != nil {
					t.Errorf("reply: %v", err)
					return
				}
				if network == "tcp" {
					err = writeDNS(far, packed)
				} else {
					_, err = far.Write(packed)
				}
				if err != nil {
					return
				}
			}
		}()
		return near, nil
	}
}

func answerA(addrs ...string) func(*dns.Msg) *dns.Msg {
	return func(q *dns.Msg) *dns.Msg {
		reply := new(dns.Msg).SetReply(q)
		for _, a := range addrs {
			reply.Answer = append(reply.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(a),
			})
		}
		return reply
	}
}

func askRelay(t *testing.T, conn net.Conn, name string) *dns.Msg {
	t.Helper()
	query := new(dns.Msg).SetQuestion(name, dns.TypeA)
	raw, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDNS(conn, raw); err != nil {
		t.Fatal(err)
	}
	raw, err = readDNS(conn, maxAnswer)
	if err != nil {
		t.Fatal(err)
	}
	reply := new(dns.Msg)
	if err := reply.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if reply.Id != query.Id || !reply.Response {
		t.Errorf("reply does not match the query: %v", reply)
	}
	return reply
}

// relayConn connects to the DNS relay of the connected tunnel.
func (l *lab) relayConn() net.Conn {
	client, server := net.Pipe()
	go l.m.current().serveDNS(context.Background(), server)
	return client
}

func TestDNSRelayRetriesTruncatedOverTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		truncated := dnsServer(t, func(q *dns.Msg) *dns.Msg {
			reply := new(dns.Msg).SetReply(q)
			reply.Truncated = true
			return reply
		})
		full := dnsServer(t, answerA("198.51.100.1", "198.51.100.2"))
		l.onDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				return truncated(ctx, network, addr)
			}
			return full(ctx, network, addr)
		})
		l.up()
		conn := l.relayConn()
		defer conn.Close()
		if got := askRelay(t, conn, "big.example."); len(got.Answer) != 2 || got.Truncated {
			t.Errorf("answer = %v", got)
		}
		if got := strings.Join(l.dials(), ","); got != "udp 10.2.0.1:53,tcp 10.2.0.1:53" {
			t.Errorf("dialed %s", got)
		}
	})
}

func TestDNSRelayRetriesSilentServerOverTCP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		silent := dnsServer(t, func(*dns.Msg) *dns.Msg { return nil })
		full := dnsServer(t, answerA("198.51.100.1"))
		l.onDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				return silent(ctx, network, addr)
			}
			return full(ctx, network, addr)
		})
		l.up()
		conn := l.relayConn()
		defer conn.Close()
		start := time.Now()
		if got := askRelay(t, conn, "a.example."); len(got.Answer) != 1 {
			t.Errorf("answer = %v", got)
		}
		if took := time.Since(start); took != 3*time.Second {
			t.Errorf("repeated over TCP after %s, want 3s", took)
		}
	})
}

func TestDNSRelayIgnoresForgedAnswers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.onDial(func(context.Context, string, string) (net.Conn, error) {
			near, far := net.Pipe()
			go func() {
				defer far.Close()
				buf := make([]byte, maxAnswer)
				n, _ := far.Read(buf)
				query := new(dns.Msg)
				_ = query.Unpack(buf[:n])
				wrongID := answerA("192.0.2.1")(query)
				wrongID.Id++
				wrongName := answerA("192.0.2.2")(query)
				wrongName.Question = []dns.Question{{Name: "other.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}}
				right := answerA("198.51.100.1")(query)
				for _, m := range []*dns.Msg{wrongID, query, wrongName, right} {
					raw, _ := m.Pack()
					_, _ = far.Write(raw)
				}
			}()
			return near, nil
		})
		l.up()
		conn := l.relayConn()
		defer conn.Close()
		got := askRelay(t, conn, "a.example.")
		if len(got.Answer) != 1 || got.Answer[0].(*dns.A).A.String() != "198.51.100.1" {
			t.Errorf("answer = %v", got)
		}
	})
}

func TestDNSRelayTriesNextServerThenFails(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		var works atomic.Bool
		works.Store(true)
		good := dnsServer(t, answerA("198.51.100.1"))
		l.onDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "10.2.0.6:53" && works.Load() {
				return good(ctx, network, addr)
			}
			return nil, io.ErrUnexpectedEOF
		})
		req := wgRequest()
		req.DNS = []netip.Addr{netip.MustParseAddr("2001:db8::53"), netip.MustParseAddr("10.2.0.5"), netip.MustParseAddr("10.2.0.6")}
		l.connect(req)
		l.tunnel().result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateConnected)
		conn := l.relayConn()
		defer conn.Close()
		if got := askRelay(t, conn, "a.example."); len(got.Answer) != 1 {
			t.Errorf("answer = %v", got)
		}
		// The IPv6 server cannot be reached by a tunnel without IPv6.
		if slices.ContainsFunc(l.dials(), func(d string) bool { return strings.Contains(d, "2001") }) {
			t.Errorf("dialed %v", l.dials())
		}
		works.Store(false)
		if got := askRelay(t, conn, "b.example."); got.Rcode != dns.RcodeServerFailure || got.Question[0].Name != "b.example." {
			t.Errorf("answer = %v, want SERVFAIL", got)
		}
	})
}

func TestDNSRelayEndsWithTheTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.onDial(dnsServer(t, func(*dns.Msg) *dns.Msg { return nil }))
		tunnel := l.up()
		old := l.m.current()
		conn := l.relayConn()
		raw, _ := new(dns.Msg).SetQuestion("a.example.", dns.TypeA).Pack()
		if err := writeDNS(conn, raw); err != nil {
			t.Fatal(err)
		}
		l.settle() // the query waits for the server
		opened := len(l.dials())
		tunnel.events(vpnapi.StateReconnecting, "lost")
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("client: %v, want EOF", err)
		}
		l.settle()
		if _, err := old.exchange(t.Context(), raw); err != ErrBlocked {
			t.Errorf("query on the old link: %v, want ErrBlocked", err)
		}
		if _, err := old.lookup(t.Context(), "a.example"); err != ErrBlocked {
			t.Errorf("lookup on the old link: %v, want ErrBlocked", err)
		}
		if len(l.dials()) != opened {
			t.Errorf("sockets were opened after the loss: %v", l.dials()[opened:])
		}
	})
}

func TestDNSRelayRefusesMalformedQueries(t *testing.T) {
	valid, _ := new(dns.Msg).SetQuestion("a.example.", dns.TypeA).Pack()
	two := slices.Clone(valid)
	two[5] = 2
	response := slices.Clone(valid)
	response[2] |= 0x80
	tests := map[string][]byte{
		"too long":      []byte("\x10\x01"),
		"too short":     []byte("\x00\x0b"),
		"two questions": append([]byte{0, byte(len(two))}, two...),
		"a response":    append([]byte{0, byte(len(response))}, response...),
		"cut name":      append([]byte{0, 14}, valid[:14]...),
	}
	for name, sent := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				l.up()
				conn := l.relayConn()
				if _, err := conn.Write(sent); err != nil {
					t.Fatal(err)
				}
				if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("read: %v, want EOF", err)
				}
				if d := l.dials(); len(d) != 0 {
					t.Errorf("dialed %v", d)
				}
			})
		})
	}
}

func TestLookupAsksForIPv6OnlyWithAnAddress(t *testing.T) {
	for _, with6 := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			var asked6 atomic.Bool
			l.onDial(dnsServer(t, func(q *dns.Msg) *dns.Msg {
				if q.Question[0].Qtype == dns.TypeAAAA {
					asked6.Store(true)
					reply := new(dns.Msg).SetReply(q)
					reply.Answer = []dns.RR{&dns.AAAA{
						Hdr:  dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET},
						AAAA: net.ParseIP("2001:db8::7"),
					}}
					return reply
				}
				return answerA("198.51.100.7")(q)
			}))
			l.connect(wgRequest())
			info := upInfo()
			if with6 {
				info.IPs = append(info.IPs, netip.MustParseAddr("fd00::2"))
			}
			l.tunnel().result <- upResult{info: info}
			l.wantState(vpnapi.StateConnected)
			got, err := l.m.current().lookup(t.Context(), "www.example.com")
			if err != nil {
				t.Fatal(err)
			}
			if asked6.Load() != with6 || (len(got) == 2) != with6 {
				t.Errorf("with IPv6 %v: %v, AAAA asked %v", with6, got, asked6.Load())
			}
		})
	}
}

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{
		"example.com": true, "example.com.": true, "_srv.example": true,
		"": false, ".": false, "a b": false, `a\.b`: false, "a\x00b": false, "é.example": false,
		strings.Repeat("a", 64) + ".example": false, "a..b": false,
	} {
		if got := validName(name); got != want {
			t.Errorf("validName(%q) = %v", name, got)
		}
	}
}

func TestDNSRelayAsksTheNextServerAfterARefusal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		var second atomic.Int32
		var rcode atomic.Int32
		first := dnsServer(t, func(q *dns.Msg) *dns.Msg { return new(dns.Msg).SetRcode(q, int(rcode.Load())) })
		answer := answerA("198.51.100.1")
		l.onDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == "10.2.0.5:53" {
				return first(ctx, network, addr)
			}
			return dnsServer(t, func(q *dns.Msg) *dns.Msg {
				second.Add(1)
				if q.Question[0].Name == "bad.example." {
					return new(dns.Msg).SetRcode(q, dns.RcodeRefused)
				}
				return answer(q)
			})(ctx, network, addr)
		})
		req := wgRequest()
		req.DNS = []netip.Addr{netip.MustParseAddr("10.2.0.5"), netip.MustParseAddr("10.2.0.6")}
		l.connect(req)
		l.tunnel().result <- upResult{info: upInfo()}
		l.wantState(vpnapi.StateConnected)
		conn := l.relayConn()
		defer conn.Close()
		for _, code := range []int32{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented} {
			rcode.Store(code)
			if got := askRelay(t, conn, "a.example."); len(got.Answer) != 1 {
				t.Errorf("rcode %d: answer = %v", code, got)
			}
		}
		if got := askRelay(t, conn, "bad.example."); got.Rcode != dns.RcodeRefused {
			t.Errorf("every server refused: answer = %v", got)
		}
		// NXDOMAIN is an answer.
		second.Store(0)
		rcode.Store(dns.RcodeNameError)
		if got := askRelay(t, conn, "none.example."); got.Rcode != dns.RcodeNameError || second.Load() != 0 {
			t.Errorf("answer = %v, the next server was asked %d times", got, second.Load())
		}
	})
}
