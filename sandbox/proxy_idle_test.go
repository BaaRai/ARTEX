package sandbox

import (
	"net"
	"testing"
	"time"
)

// Audit N2: a relayed tunnel that goes silent in both directions must tear
// itself down instead of pinning goroutines and fds forever.

func TestRelayIdleTimeoutTearsDownSilentTunnel(t *testing.T) {
	prev := tunnelIdle
	tunnelIdle = 80 * time.Millisecond
	t.Cleanup(func() { tunnelIdle = prev })

	cA, cB := net.Pipe()
	uA, uB := net.Pipe()
	defer cB.Close()
	defer uB.Close()

	done := make(chan int64, 1)
	start := time.Now()
	go func() { done <- relayBidirectional(cA, cA, uA) }()
	select {
	case n := <-done:
		if n != 0 {
			t.Fatalf("silent tunnel moved %d bytes", n)
		}
		if el := time.Since(start); el > 3*time.Second {
			t.Fatalf("idle teardown took %v", el)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay never returned on a silent tunnel (idle deadline not armed)")
	}
}

func TestRelayStillForwardsBothDirections(t *testing.T) {
	prev := tunnelIdle
	tunnelIdle = 300 * time.Millisecond // traffic flows, then silence tears down
	t.Cleanup(func() { tunnelIdle = prev })

	cA, cB := net.Pipe()
	uA, uB := net.Pipe()
	defer cA.Close()
	defer cB.Close()
	defer uA.Close()
	defer uB.Close()

	// Echo server on the upstream side.
	go func() {
		b := make([]byte, 64)
		for {
			n, err := uB.Read(b)
			if err != nil {
				return
			}
			if _, werr := uB.Write(b[:n]); werr != nil {
				return
			}
		}
	}()
	go func() { _, _ = cB.Write([]byte("ping")) }()
	// net.Pipe is unbuffered: something must drain the client side or the
	// echo write blocks until the idle deadline tears the relay down.
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		b := make([]byte, 64)
		for {
			if _, err := cB.Read(b); err != nil {
				return
			}
		}
	}()

	done := make(chan int64, 1)
	go func() { done <- relayBidirectional(cA, cA, uA) }()
	select {
	case n := <-done:
		if n < 8 { // "ping" out + echoed "ping" back
			t.Fatalf("forwarded bytes = %d, want >= 8", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("relay stuck with live traffic")
	}
}
