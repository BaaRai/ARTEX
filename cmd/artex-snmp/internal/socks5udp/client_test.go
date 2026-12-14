package socks5udp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// startRelayProxy serves SOCKS5 with UDP enabled on loopback, scoped to
// 127.0.0.1/32, and returns the proxy address.
func startRelayProxy(t *testing.T, bounds sandbox.UDPRelayConfig) string {
	t.Helper()
	policy, err := sandbox.NewEgressPolicy("socks5udp-test", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)
	proxy.UDPEnabled = true
	proxy.UDPBounds = bounds
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = listener.Close() })
	go func() { _ = proxy.ServeSOCKS5(ctx, listener) }()
	return listener.Addr().String()
}

// startEchoServer replies "ECHO:"+payload to every datagram.
func startEchoServer(t *testing.T) string {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			_, _ = conn.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), from)
		}
	}()
	return conn.LocalAddr().String()
}

func exchange(t *testing.T, conn net.Conn, payload string) string {
	t.Helper()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte(payload)); err != nil {
		t.Fatalf("write %q: %v", payload, err)
	}
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read after %q: %v", payload, err)
	}
	return string(buf[:n])
}

func TestClient_SendReceive(t *testing.T) {
	proxyAddr := startRelayProxy(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, proxyAddr, echoAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	if got := exchange(t, conn, "ping"); got != "ECHO:ping" {
		t.Fatalf("got %q, want ECHO:ping", got)
	}
}

func TestClient_ReassociatesAfterClose(t *testing.T) {
	proxyAddr := startRelayProxy(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 300 * time.Millisecond})
	echoAddr := startEchoServer(t)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, proxyAddr, echoAddr)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	if got := exchange(t, conn, "one"); got != "ECHO:one" {
		t.Fatalf("got %q", got)
	}
	reassociable := conn.(*Conn)
	firstLocal := reassociable.LocalAddr().String()
	if n := reassociable.associations.Load(); n != 1 {
		t.Fatalf("associations before idle = %d, want 1", n)
	}
	// Let the relay idle out and tear the association down.
	time.Sleep(900 * time.Millisecond)
	if got := exchange(t, conn, "two"); got != "ECHO:two" {
		t.Fatalf("after re-association got %q", got)
	}
	time.Sleep(900 * time.Millisecond)
	if got := exchange(t, conn, "three"); got != "ECHO:three" {
		t.Fatalf("after second re-association got %q", got)
	}
	if n := reassociable.associations.Load(); n < 3 {
		t.Fatalf("associations = %d, want >= 3 (initial + 2 re-associations)", n)
	}
	if reassociable.LocalAddr().String() == firstLocal {
		t.Fatalf("local UDP addr unchanged (%s): no new socket", firstLocal)
	}
}

func TestClient_ErrorsWhenProxyUnset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	for _, proxyAddr := range []string{"", "not-an-address", "127.0.0.1:0"} {
		if conn, err := Dial(ctx, proxyAddr, "127.0.0.1:161"); err == nil {
			_ = conn.Close()
			t.Fatalf("Dial(%q) succeeded, want error", proxyAddr)
		}
	}
	if conn, err := Dial(ctx, "127.0.0.1:1", "bad-target"); err == nil {
		_ = conn.Close()
		t.Fatal("bad target accepted")
	}
}

func TestClient_ReadDeadlineFires(t *testing.T) {
	proxyAddr := startRelayProxy(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	conn, err := Dial(context.Background(), proxyAddr, startEchoServer(t))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()

	for name, deadline := range map[string]time.Time{
		"future": time.Now().Add(150 * time.Millisecond),
		"past":   time.Now().Add(-time.Second),
	} {
		_ = conn.SetReadDeadline(deadline)
		start := time.Now()
		_, readErr := conn.Read(make([]byte, 64))
		var netErr net.Error
		if !errors.As(readErr, &netErr) || !netErr.Timeout() {
			t.Fatalf("%s: err = %v, want timeout net.Error", name, readErr)
		}
		if !errors.Is(readErr, os.ErrDeadlineExceeded) {
			t.Fatalf("%s: err = %v, want os.ErrDeadlineExceeded", name, readErr)
		}
		if time.Since(start) > 2*time.Second {
			t.Fatalf("%s: Read took %v", name, time.Since(start))
		}
	}
}

func TestClient_CloseUnblocksRead(t *testing.T) {
	proxyAddr := startRelayProxy(t, sandbox.UDPRelayConfig{MaxDatagrams: 100, MaxBytes: 1 << 20, IdleTimeout: 5 * time.Second})
	conn, err := Dial(context.Background(), proxyAddr, startEchoServer(t))
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	readResult := make(chan error, 1)
	go func() {
		_, readErr := conn.Read(make([]byte, 64))
		readResult <- readErr
	}()
	time.Sleep(150 * time.Millisecond)
	if err := conn.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case readErr := <-readResult:
		if !errors.Is(readErr, net.ErrClosed) {
			t.Fatalf("Read err = %v, want net.ErrClosed", readErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read still blocked after Close")
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := conn.Write([]byte("x")); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Write after Close err = %v, want net.ErrClosed", err)
	}
}

func TestClient_CloseAbortsInFlightHandshake(t *testing.T) {
	stalled, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer stalled.Close()
	go func() {
		for {
			accepted, acceptErr := stalled.Accept()
			if acceptErr != nil {
				return
			}
			defer accepted.Close() // never answers the greeting
		}
	}()
	conn := &Conn{proxyAddr: stalled.Addr().String(), targetHost: "127.0.0.1", targetPort: 9, closing: make(chan struct{})}
	snapshotResult := make(chan error, 1)
	go func() {
		_, snapErr := conn.snapshot(context.Background())
		snapshotResult <- snapErr
	}()
	time.Sleep(150 * time.Millisecond)
	closeDone := make(chan struct{})
	go func() { _ = conn.Close(); _ = conn.SetReadDeadline(time.Now()); close(closeDone) }()
	select {
	case <-closeDone:
	case <-time.After(2 * time.Second):
		t.Fatal("Close/SetReadDeadline blocked behind handshake")
	}
	select {
	case snapErr := <-snapshotResult:
		if !errors.Is(snapErr, net.ErrClosed) {
			t.Fatalf("snapshot err = %v, want net.ErrClosed", snapErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake not aborted by Close")
	}
}

// TestClient_FallsBackToProxyHostForUnspecifiedBind uses a stub SOCKS5 server
// whose ASSOCIATE reply carries BND.ADDR 0.0.0.0.
func TestClient_FallsBackToProxyHostForUnspecifiedBind(t *testing.T) {
	relayUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("udp listen: %v", err)
	}
	defer relayUDP.Close()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, readErr := relayUDP.ReadFromUDP(buf)
			if readErr != nil {
				return
			}
			if n < 10 {
				continue
			}
			reply := append([]byte{0, 0, 0, 0x01, 127, 0, 0, 1, 0, 9}, "ECHO:"...)
			reply = append(reply, buf[10:n]...)
			_, _ = relayUDP.WriteToUDP(reply, from)
		}
	}()
	relayPort := relayUDP.LocalAddr().(*net.UDPAddr).Port

	tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("tcp listen: %v", err)
	}
	defer tcpListener.Close()
	go func() {
		control, acceptErr := tcpListener.Accept()
		if acceptErr != nil {
			return
		}
		defer control.Close()
		_ = control.SetDeadline(time.Now().Add(5 * time.Second))
		greeting := make([]byte, 3)
		request := make([]byte, 10)
		if _, e := io.ReadFull(control, greeting); e != nil {
			return
		}
		_, _ = control.Write([]byte{0x05, 0x00})
		if _, e := io.ReadFull(control, request); e != nil {
			return
		}
		reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
		binary.BigEndian.PutUint16(reply[8:], uint16(relayPort))
		_, _ = control.Write(reply)
		_, _ = io.Copy(io.Discard, control)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := Dial(ctx, tcpListener.Addr().String(), "127.0.0.1:161")
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer conn.Close()
	if got := exchange(t, conn, "fb"); got != "ECHO:fb" {
		t.Fatalf("got %q, want ECHO:fb", got)
	}
}
