package server

import (
	"net"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/proxy"
)

// TestManagerSocksWiring verifies NewManager starts the SOCKS5 listener next to
// the recording proxy (derived address, ARTEX_SOCKS_ADDR override) and tunnels
// a connection through it to a plain TCP target.
func TestManagerSocksWiring(t *testing.T) {
	// Reserve two ports up front: one for the HTTP recording proxy, one for
	// the SOCKS5 listener the manager derives (overridden here explicitly).
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve port: %v", err)
		}
		addr := l.Addr().String()
		_ = l.Close()
		return addr
	}
	httpAddr, socksAddr := free(), free()
	t.Setenv("ARTEX_SOCKS_ADDR", socksAddr)

	m, err := NewManager(t.TempDir(), httpAddr)
	if err != nil {
		db.SkipPGUnavailable(t, err)
	}
	defer m.Close()

	if m.socks == nil {
		t.Fatal("manager did not start the SOCKS5 listener")
	}
	if got := m.socks.Addr(); got != socksAddr {
		t.Fatalf("socks listener on %s, want %s", got, socksAddr)
	}

	// A plain echo server stands in for any raw-TCP target.
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				for {
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if _, err := c.Write(buf[:n]); err != nil {
						return
					}
				}
			}(c)
		}
	}()

	dialer, err := proxy.SOCKS5("tcp", m.socks.Addr(), nil, proxy.Direct)
	if err != nil {
		t.Fatalf("socks5 dialer: %v", err)
	}
	c, err := dialer.Dial("tcp", echo.Addr().String())
	if err != nil {
		t.Fatalf("dial through socks5: %v", err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello socks5")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 32)
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "hello socks5" {
		t.Fatalf("echo = %q, want %q", buf[:n], "hello socks5")
	}
}