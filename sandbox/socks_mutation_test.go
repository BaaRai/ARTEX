package sandbox

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// mutationGuard is a small always-on mutation cap for the SOCKS5 scan-only tests.
func mutationGuard() *ratecap.MutationGuard {
	return ratecap.NewMutationGuard(ratecap.MutationCap{Window: time.Minute, Max: 3, Pause: time.Minute}, nil)
}

// TestSOCKS5ConnRateServerSpeaksFirst checks that under a connection rate the
// proxy relays a server that speaks first (a banner) without waiting for the
// client, and still holds the client's answer to the request rate.
func TestSOCKS5ConnRateServerSpeaksFirst(t *testing.T) {
	const banner = "SSH-2.0-test\r\n"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_, _ = conn.Write([]byte(banner)) // server speaks first
				_, _ = io.Copy(conn, conn)        // then echo
			}()
		}
	}()
	// Connections open freely; the request bucket admits one (host burst 1), so
	// the first answer is relayed and the second is held.
	rate := ratecap.NewRunLimiter(ratecap.RateCap{ConnRPS: 100, ConnBurst: 100, HostRPS: 1, HostBurst: 1, MaxWait: 0}, frozen())
	_, _, socksAddr, _, _ := limitedProxy(t, 8, time.Minute, rate)

	// conn1 reads the banner without sending anything: it must arrive.
	c1, r1 := socksConnect(t, socksAddr, ln.Addr().String())
	if r1 != 0x00 {
		t.Fatalf("conn1 reply = %#x, want 0x00", r1)
	}
	_ = c1.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(banner))
	if _, err := io.ReadFull(c1, got); err != nil || string(got) != banner {
		t.Fatalf("banner must be relayed before the client sends: %q %v", got, err)
	}
	// conn1 then answers: it takes the one request token and is echoed.
	if _, err := c1.Write([]byte("hi")); err != nil {
		t.Fatalf("conn1 write: %v", err)
	}
	echo := make([]byte, 2)
	if _, err := io.ReadFull(c1, echo); err != nil || string(echo) != "hi" {
		t.Fatalf("conn1 answer should be relayed and echoed: %q %v", echo, err)
	}

	// conn2 also gets the banner (server speaks first, no request token), but its
	// answer finds no request token and the connection is closed.
	c2, r2 := socksConnect(t, socksAddr, ln.Addr().String())
	if r2 != 0x00 {
		t.Fatalf("conn2 reply = %#x, want 0x00", r2)
	}
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	got2 := make([]byte, len(banner))
	if _, err := io.ReadFull(c2, got2); err != nil || string(got2) != banner {
		t.Fatalf("conn2 banner must still be relayed: %q %v", got2, err)
	}
	if _, err := c2.Write([]byte("hi")); err != nil {
		t.Fatalf("conn2 write: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c2, make([]byte, 2)); err == nil {
		t.Fatal("conn2 answer must be held to the request rate: no echo, connection closed")
	}
}

// TestSOCKS5ConnRateSplitsConnAndRequest checks the connection/request split:
// opening a SOCKS5 connection takes a connection token, and the first byte the
// client sends takes a request token. With the request bucket exhausted, a
// connection opens but its first byte is refused and reaches nothing, while a
// connection that sends nothing spends no request token.
func TestSOCKS5ConnRateSplitsConnAndRequest(t *testing.T) {
	// Connections open freely (burst 100); the request bucket admits one (host
	// burst 1, no refill in the test window), MaxWait 0 refuses the rest at once.
	// The limiter is set before the proxy serves, so the handler never races it.
	rate := ratecap.NewRunLimiter(ratecap.RateCap{ConnRPS: 100, ConnBurst: 100, HostRPS: 1, HostBurst: 1, MaxWait: 0}, frozen())
	_, _, socksAddr, echo, _ := limitedProxy(t, 8, time.Minute, rate)

	// A connection that sends a byte spends the one request token and is relayed.
	c1, reply1 := socksConnect(t, socksAddr, echo)
	if reply1 != 0x00 {
		t.Fatalf("conn1 reply = %#x, want 0x00", reply1)
	}
	if _, err := c1.Write([]byte("ping")); err != nil {
		t.Fatalf("conn1 write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(c1, got); err != nil || string(got) != "ping" {
		t.Fatalf("conn1 should relay once a request token is taken: %q %v", got, err)
	}

	// A second connection opens (connection token), but its first byte finds no
	// request token (MaxWait 0) and is cut off: the echo target sees nothing back.
	c2, reply2 := socksConnect(t, socksAddr, echo)
	if reply2 != 0x00 {
		t.Fatalf("conn2 reply = %#x, want 0x00 (connection token still available)", reply2)
	}
	if _, err := c2.Write([]byte("ping")); err != nil {
		t.Fatalf("conn2 write: %v", err)
	}
	_ = c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c2, make([]byte, 1)); err == nil {
		t.Fatal("conn2 is held to the request rate: its byte must not be relayed and the connection is closed")
	}
}

// closedAddr returns a 127.0.0.1 address that was just freed, so a dial to it is
// refused: a closed port for the scan.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := ln.Addr().String()
	ln.Close()
	return a
}

// TestSOCKS5MutationCapReadsOpenAndClosed checks that, with a mutation cap on,
// a SOCKS5 connect still reports an open port (reply 0x00) and a closed port
// (a non-zero reply), so the nmap wrapper's scan works.
func TestSOCKS5MutationCapReadsOpenAndClosed(t *testing.T) {
	p, _, socksAddr, echo, _ := limitedProxy(t, 4, time.Minute)
	p.Mutation = mutationGuard()

	if _, reply := socksConnect(t, socksAddr, echo); reply != 0x00 {
		t.Fatalf("open port reply = %#x, want 0x00 (succeeded)", reply)
	}
	if _, reply := socksConnect(t, socksAddr, closedAddr(t)); reply == 0x00 {
		t.Fatalf("closed port reply = %#x, want non-zero (refused/unreachable)", reply)
	}
}

// TestSOCKS5MutationCapDropsPayload checks that, with a mutation cap on, a client
// that sends a request over SOCKS5 is cut off and the target sees none of it,
// while the connect itself still answered the scan.
func TestSOCKS5MutationCapDropsPayload(t *testing.T) {
	recv := make(chan struct{}, 1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				b := make([]byte, 1)
				if n, _ := conn.Read(b); n > 0 {
					select {
					case recv <- struct{}{}:
					default:
					}
				}
			}()
		}
	}()

	p, _, socksAddr, _, _ := limitedProxy(t, 4, time.Minute)
	p.Mutation = mutationGuard()
	c, reply := socksConnect(t, socksAddr, ln.Addr().String())
	if reply != 0x00 {
		t.Fatalf("reply = %#x, want 0x00", reply)
	}
	// Send a request over the SOCKS5 connection; the proxy must forward none of it.
	if _, err := c.Write([]byte("POST /x HTTP/1.1\r\nHost: t\r\n\r\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// The proxy must close the connection after the first client byte, not
	// forward it. Require a real close (EOF or reset), not a read timeout: a
	// timeout would also pass the old check while the payload sat forwarded.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
		t.Fatal("the proxy should close the connection after a payload attempt over SOCKS5")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("client read timed out; the proxy should close the connection after a SOCKS5 payload, got %v", err)
	}
	// Confirm the target received nothing. If the proxy had forwarded the
	// payload the target goroutine would signal within the window; a quiet
	// window means the byte never left the proxy.
	select {
	case <-recv:
		t.Fatal("the target received client payload over a mutation-capped SOCKS5 connection")
	case <-time.After(time.Second):
	}
}
