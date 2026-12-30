package sandbox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/ratecap"
)

// panelDialCapHarness starts a raw TCP target that records how many bytes it
// receives, an egress policy routed to it, and a panel-dial proxy over httptest.
// The caller sets ep.Rate / ep.Mutation before dialing. received() returns the
// byte count the target got; readDone receives once each accepted connection's
// first read returns, so a test can wait for the target rather than sleep.
func panelDialCapHarness(t *testing.T) (ep *EgressProxy, proxyAddr, token, targetAddr string, received func() int, readDone <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	targetPort := ln.Addr().(*net.TCPAddr).Port

	var mu sync.Mutex
	got := 0
	done := make(chan struct{}, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				b := make([]byte, 4096)
				n, _ := conn.Read(b)
				if n > 0 {
					mu.Lock()
					got += n
					mu.Unlock()
					_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nPONG")
				}
				select {
				case done <- struct{}{}:
				default:
				}
			}(c)
		}
	}()

	logger := NewEgressLogger("t-caps", "", io.Discard)
	t.Cleanup(func() { logger.Close() })
	pol, err := NewEgressPolicy("t-caps", []string{"target.example.test"}, nil, logger)
	if err != nil {
		t.Fatal(err)
	}
	pol.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("198.51.100.10")}, nil
	}
	pol.Dialer = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}

	token, err = newPanelDialToken()
	if err != nil {
		t.Fatal(err)
	}
	ep, err = NewPanelDialProxy(pol, token)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(ep)
	t.Cleanup(srv.Close)
	received = func() int { mu.Lock(); defer mu.Unlock(); return got }
	return ep, srv.Listener.Addr().String(), token, "target.example.test:" + strconv.Itoa(targetPort), received, done
}

// TestPanelDialMutationCapScanOnly checks that, with a mutation cap set, a
// panel-dial raw tunnel is scan-only: the CONNECT is answered (a scan sees it
// open) but a client payload never reaches the target. A raw tunnel shows no
// verb, so the cap keeps it connection-only, the same shape SOCKS5 takes.
func TestPanelDialMutationCapScanOnly(t *testing.T) {
	ep, proxyAddr, token, targetAddr, received, readDone := panelDialCapHarness(t)
	ep.Mutation = ratecap.NewMutationGuard(ratecap.MutationCap{Window: time.Minute, Max: 1, Pause: time.Minute}, nil)

	conn, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", targetAddr)
	if err != nil {
		t.Fatalf("dial (scan) should still establish the tunnel: %v", err)
	}
	defer conn.Close()
	// Send a request payload; the proxy must forward none of it and close.
	if _, err := io.WriteString(conn, "POST /x HTTP/1.1\r\nHost: target.example.test\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(conn, make([]byte, 1)); err == nil {
		t.Fatal("scan-only tunnel should close without a reply after a payload")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("scan-only tunnel should close, not hang: %v", err)
	}
	// Wait for the target's read to return rather than sleeping: the proxy dialed
	// the target (the scan), so its reader runs and must see no payload bytes.
	select {
	case <-readDone:
	case <-time.After(3 * time.Second):
		t.Fatal("target reader never completed")
	}
	if n := received(); n != 0 {
		t.Fatalf("target received %d payload bytes over a mutation-capped panel-dial tunnel, want 0", n)
	}
}

// TestPanelDialConnRateGatesOpens checks that the connection rate caps panel-dial
// opens: with a burst of 1 and a frozen clock (no refill), the second open is
// refused before any dial, with a rate-limit error. The limiter is the run's;
// panel-dial shares it with the front proxy.
func TestPanelDialConnRateGatesOpens(t *testing.T) {
	ep, proxyAddr, token, targetAddr, _, _ := panelDialCapHarness(t)
	frozen := func() time.Time { return time.Unix(0, 0) }
	ep.Rate = ratecap.NewRunLimiter(ratecap.RateCap{ConnRPS: 1, ConnBurst: 1, MaxWait: 0}, frozen)

	c1, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", targetAddr)
	if err != nil {
		t.Fatalf("first open should pass the conn rate: %v", err)
	}
	defer c1.Close()
	c2, err := DialPanelProxy(context.Background(), proxyAddr, token, "rawhttp", targetAddr)
	if err == nil {
		c2.Close()
		t.Fatal("second open should be refused by the connection rate cap")
	}
	if !errors.Is(err, ErrPanelDialRateLimited) {
		t.Fatalf("second open error = %v, want ErrPanelDialRateLimited", err)
	}
}
