package vpn

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/miekg/dns"

	"github.com/Autumn-27/artex/internal/proxyguard"
	"github.com/Autumn-27/artex/internal/vpnapi"
)

// pipeListener is a net.Listener on net.Pipe, so that a synctest bubble can
// tell when everything waits.
type pipeListener struct {
	conns  chan net.Conn
	closed chan struct{}
}

func (p *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-p.conns:
		return c, nil
	case <-p.closed:
		return nil, net.ErrClosed
	}
}
func (p *pipeListener) Close() error   { close(p.closed); return nil }
func (p *pipeListener) Addr() net.Addr { return &net.TCPAddr{} }

// serveLab runs ServeSOCKS for l and returns a function that connects to it.
func serveLab(l *lab) (dial func() net.Conn, stop func()) {
	ln := &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeSOCKS(ctx, ln, testToken, l.m) }()
	dial = func() net.Conn {
		client, server := net.Pipe()
		ln.conns <- server
		return client
	}
	return dial, func() {
		cancel()
		if err := <-done; err != nil {
			l.Errorf("ServeSOCKS: %v", err)
		}
	}
}

func exchange(t *testing.T, conn net.Conn, send string, want string) {
	t.Helper()
	if _, err := io.WriteString(conn, send); err != nil {
		t.Fatalf("write %q: %v", send, err)
	}
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != want {
		t.Fatalf("answer to %q = %q (%v), want %q", send, got, err, want)
	}
}

func login(user, pass string) string {
	return "\x01" + string(rune(len(user))) + user + string(rune(len(pass))) + pass
}

func authenticate(t *testing.T, conn net.Conn) {
	t.Helper()
	exchange(t, conn, "\x05\x02\x00\x02", "\x05\x02")
	exchange(t, conn, login(vpnapi.SocksUser, testToken), "\x01\x00")
}

func domainRequest(command byte, host string, port uint16) string {
	return string([]byte{5, command, 0, 3, byte(len(host))}) + host + string([]byte{byte(port >> 8), byte(port)})
}

// request logs in, sends a request and returns the reply code.
func request(t *testing.T, conn net.Conn, req string) byte {
	t.Helper()
	authenticate(t, conn)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	var reply [10]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 5 || !bytes.Equal(reply[2:], []byte{0, 1, 0, 0, 0, 0, 0, 0}) {
		t.Errorf("reply = %v", reply)
	}
	return reply[1]
}

const ipRequest = "\x05\x01\x00\x01\xc6\x33\x64\x01\x00\x50" // 198.51.100.1:80

func TestSOCKSRelays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		far := l.pipes()
		tunnel := l.up()
		dial, stop := serveLab(l)
		defer stop()
		conn := dial()
		if code := request(t, conn, ipRequest); code != 0 {
			t.Fatalf("reply %d", code)
		}
		remote := <-far
		go func() { _, _ = io.WriteString(conn, "ping") }()
		exchange(t, remote, "", "ping")
		go func() { _, _ = io.WriteString(remote, "pong") }()
		exchange(t, conn, "", "pong")
		if got := strings.Join(l.dials(), ","); got != "tcp 198.51.100.1:80" {
			t.Errorf("dialed %s", got)
		}
		// Losing the tunnel ends the client's connection too.
		tunnel.events(vpnapi.StateReconnecting, "lost")
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("client after the loss: %v, want EOF", err)
		}
	})
}

func TestSOCKSRejectsWrongToken(t *testing.T) {
	tests := map[string][2]string{
		"wrong token": {vpnapi.SocksUser, testToken + "x"},
		"prefix":      {vpnapi.SocksUser, testToken[:len(testToken)-1]},
		"empty":       {vpnapi.SocksUser, ""},
		"wrong user":  {"root", testToken},
	}
	for name, cred := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				l.pipes()
				l.up()
				dial, stop := serveLab(l)
				defer stop()
				conn := dial()
				exchange(t, conn, "\x05\x01\x02", "\x05\x02")
				exchange(t, conn, login(cred[0], cred[1]), "\x01\x01")
				if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
					t.Errorf("connection after a wrong login: %v, want EOF", err)
				}
				if d := l.dials(); len(d) != 0 {
					t.Errorf("dialed %v", d)
				}
			})
		})
	}
}

func TestSOCKSNeedsAuthentication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.up()
		dial, stop := serveLab(l)
		defer stop()
		conn := dial()
		exchange(t, conn, "\x05\x01\x00", "\x05\xff")
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("connection: %v, want EOF", err)
		}
		// SOCKS4 gets nothing at all.
		conn = dial()
		_, _ = io.WriteString(conn, "\x04\x01")
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("SOCKS4: %v, want EOF", err)
		}
	})
}

func TestSOCKSRefusesUDPAndBind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.pipes()
		l.up()
		dial, stop := serveLab(l)
		defer stop()
		for _, command := range []byte{2, 3, 0, 0xf0} {
			req := []byte(ipRequest)
			req[1] = command
			if code := request(t, dial(), string(req)); code != 7 {
				t.Errorf("command %d: reply %d, want 7", command, code)
			}
			if code := request(t, dial(), domainRequest(command, vpnapi.DNSHost, 53)); code != 7 {
				t.Errorf("command %d to the DNS relay: reply %d, want 7", command, code)
			}
		}
		if code := request(t, dial(), "\x05\x01\x00\x02"); code != 8 {
			t.Errorf("unknown address type: reply %d, want 8", code)
		}
		if d := l.dials(); len(d) != 0 {
			t.Errorf("dialed %v", d)
		}
	})
}

func TestSOCKSReplies(t *testing.T) {
	tests := map[string]struct {
		err  error
		want byte
	}{
		"refused":     {&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}, 5},
		"unreachable": {&net.OpError{Op: "dial", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}, 4},
		"blocked":     {ErrBlocked, 2},
		"other":       {errors.New("other"), 1},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := newLab(t)
				defer l.finish()
				l.up()
				l.onDial(func(context.Context, string, string) (net.Conn, error) { return nil, tt.err })
				dial, stop := serveLab(l)
				defer stop()
				if code := request(t, dial(), ipRequest); code != tt.want {
					t.Errorf("reply %d, want %d", code, tt.want)
				}
			})
		})
	}
	t.Run("not connected", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			l := newLab(t)
			defer l.finish()
			dial, stop := serveLab(l)
			defer stop()
			for _, req := range []string{ipRequest, domainRequest(1, "example.com", 443), domainRequest(1, vpnapi.DNSHost, 53)} {
				if code := request(t, dial(), req); code != 2 {
					t.Errorf("reply %d, want 2", code)
				}
			}
			if d := l.dials(); len(d) != 0 {
				t.Errorf("dialed %v", d)
			}
		})
	})
}

func TestSOCKSRoutesDNSHostToRelay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.onDial(dnsServer(t, answerA("198.51.100.7")))
		l.up()
		dial, stop := serveLab(l)
		defer stop()
		for _, host := range []string{vpnapi.DNSHost, strings.ToUpper(vpnapi.DNSHost) + "."} {
			conn := dial()
			if code := request(t, conn, domainRequest(1, host, 53)); code != 0 {
				t.Fatalf("reply %d", code)
			}
			client := &dns.Conn{Conn: conn}
			// One connection carries several queries. dns.Conn frames as TCP
			// unless the connection is a net.PacketConn.
			for _, name := range []string{"a.example.", "b.example."} {
				got := askRelay(t, client.Conn, name)
				if len(got.Answer) != 1 || got.Question[0].Name != name {
					t.Errorf("answer = %v", got)
				}
			}
			conn.Close()
		}
		for _, d := range l.dials() {
			if d != "udp 10.2.0.1:53" {
				t.Errorf("dialed %s", d)
			}
		}
		if code := request(t, dial(), domainRequest(1, vpnapi.DNSHost, 80)); code != 2 {
			t.Errorf("port 80 of the relay: reply %d, want 2", code)
		}
	})
}

func TestSOCKSResolvesNamesThroughTheTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		server := dnsServer(t, func(q *dns.Msg) *dns.Msg {
			if q.Question[0].Name != "www.example.com." {
				return new(dns.Msg).SetRcode(q, dns.RcodeNameError)
			}
			return answerA("127.0.0.1", "198.51.100.7")(q)
		})
		l.onDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if network == "udp" {
				return server(ctx, network, addr)
			}
			near, _ := net.Pipe()
			return near, nil
		})
		l.up()
		dial, stop := serveLab(l)
		defer stop()
		if code := request(t, dial(), domainRequest(1, "www.example.com", 443)); code != 0 {
			t.Errorf("reply %d", code)
		}
		// The loopback address that the server gave is not dialled.
		if got := strings.Join(l.dials(), ","); got != "udp 10.2.0.1:53,tcp 198.51.100.7:443" {
			t.Errorf("dialed %s", got)
		}
		if code := request(t, dial(), domainRequest(1, "missing.example.com", 443)); code != 4 {
			t.Errorf("unknown name: reply %d, want 4", code)
		}
	})
}

func TestSOCKSHandshakeTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		dial, stop := serveLab(l)
		defer stop()
		start := time.Now()
		conn := dial()
		authenticate(t, conn)
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Errorf("silent client: %v, want EOF", err)
		}
		if took := time.Since(start); took != handshakeTimeout {
			t.Errorf("closed after %s, want %s", took, handshakeTimeout)
		}
	})
}

func TestSOCKSLimitsRelays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newLab(t)
		defer l.finish()
		l.pipes()
		l.up()
		dial, stop := serveLab(l)
		defer stop()
		clients := make([]net.Conn, proxyguard.MaxOpen)
		for i := range clients {
			clients[i] = dial()
			l.onDial(func(context.Context, string, string) (net.Conn, error) {
				near, _ := net.Pipe()
				return near, nil
			})
			if code := request(t, clients[i], ipRequest); code != 0 {
				t.Fatalf("relay %d: reply %d", i, code)
			}
		}
		if code := request(t, dial(), ipRequest); code != 1 {
			t.Errorf("one relay too many: reply %d, want 1", code)
		}
		clients[0].Close()
		l.settle()
		if code := request(t, dial(), ipRequest); code != 0 {
			t.Errorf("after one has closed: reply %d", code)
		}
	})
}

// Half-close needs real sockets: a net.Pipe has no CloseWrite.
func TestRelayHalfClose(t *testing.T) {
	pair := func() (a, b *net.TCPConn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close(); s.Close() })
		return c.(*net.TCPConn), s.(*net.TCPConn)
	}
	client, clientSide := pair()
	remoteSide, server := pair()
	l := newLink(upInfo(), nil, nil)
	defer l.close()
	done := make(chan struct{})
	go func() {
		relay(clientSide, &linkConn{Conn: remoteSide, link: l})
		close(done)
	}()

	_, _ = client.Write([]byte("request"))
	_ = client.CloseWrite()
	if got, err := io.ReadAll(server); err != nil || string(got) != "request" {
		t.Fatalf("server read %q, %v", got, err)
	}
	// The other direction is still open after the end of the first.
	_, _ = server.Write([]byte("response"))
	server.Close()
	if got, err := io.ReadAll(client); err != nil || string(got) != "response" {
		t.Fatalf("client read %q, %v", got, err)
	}
	<-done
}
