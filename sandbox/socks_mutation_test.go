package sandbox

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// mutationGuard is a small always-on mutation cap for the SOCKS5 scan-only tests.
func mutationGuard() *ratecap.MutationGuard {
	return ratecap.NewMutationGuard(ratecap.MutationCap{Window: time.Minute, Max: 3, Pause: time.Minute}, nil)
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
	var got int64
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
					atomic.AddInt64(&got, 1)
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
	// The proxy closes the connection after the first client byte.
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(c, make([]byte, 1)); err == nil {
		t.Fatal("the proxy should close the connection after a payload attempt over SOCKS5")
	}
	if n := atomic.LoadInt64(&got); n != 0 {
		t.Fatal("the target received client payload over a mutation-capped SOCKS5 connection")
	}
}
