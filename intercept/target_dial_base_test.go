package intercept

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// PinnedDialerDirectBase is the dial of a direct hop whose connection is opened
// by a caller-supplied base (the sandbox scope dialer under a required-mode
// http tool's own proxy, #1061). The gate decides on the name exactly as
// PinnedDialerDirect does — a pin that no longer holds the fresh answer refuses
// the dial — and the address it compares is what base receives, so the second
// egress check sees the pinned address, not the name.
func TestPinnedDialerDirectBase(t *testing.T) {
	g, rec := dialGate(t)
	_, _, port := pinnedServer(t, "proxied")
	g.res.set("proxy.example.com", "203.0.113.7")
	g.pin("proxy.example.com", 8080, "203.0.113.7")
	rec.route("203.0.113.7:8080", "127.0.0.1:"+port) // the pinned address is reachable through the recorder
	var baseGot []string
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		baseGot = append(baseGot, addr)
		return rec.dial(ctx, network, addr)
	}
	dial := PinnedDialerDirectBase("http tool", base)
	dialCtx := func() context.Context { return WithTargetScope(context.Background(), g.scope) }

	// The answer still matches the pin: the dial goes through base, on the
	// pinned address — never on the name.
	conn, err := dial(dialCtx(), "tcp", "proxy.example.com:8080")
	if err != nil {
		t.Fatalf("dial within the pin: %v", err)
	}
	conn.Close()
	if len(baseGot) != 1 || baseGot[0] != "203.0.113.7:8080" {
		t.Fatalf("base dialled %v, want the pinned address only", baseGot)
	}
	if got := rec.calls(); len(got) != 1 || got[0] != "203.0.113.7:8080" {
		t.Fatalf("dialled %v, want the pinned address", got)
	}

	// A stale cached answer must not sneak a stale address through: the dial
	// decides on a fresh lookup (the refusal of an answer that left the pin is
	// pinned end-to-end at the server level, TestSandboxHTTPToolOwnProxyRebindingRefused;
	// this fixture cannot raise the request row that path needs).
	baseGot = nil
	g.expire()
	g.res.set("proxy.example.com", "203.0.113.7")
	if _, err := dial(dialCtx(), "tcp", "proxy.example.com:8080"); err != nil {
		t.Fatalf("dial on a fresh lookup within the pin: %v", err)
	}
	if len(baseGot) != 1 || baseGot[0] != "203.0.113.7:8080" {
		t.Fatalf("base dialled %v after expiry, want the pinned address", baseGot)
	}
}

// Without a scope in ctx, a scoped base dialer fails closed: the hop names a
// target and the gate's answer cannot be reached, so nothing is dialled.
func TestPinnedDialerDirectBaseScopeLostFailsClosed(t *testing.T) {
	g, _ := dialGate(t)
	g.res.set("proxy.example.com", "203.0.113.7")
	g.pin("proxy.example.com", 8080, "203.0.113.7")
	called := false
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		called = true
		return nil, errors.New("base must not be reached")
	}
	dial := PinnedDialerDirectBase("http tool", base)
	if _, err := dial(context.Background(), "tcp", "proxy.example.com:8080"); err == nil || !strings.Contains(err.Error(), TargetGateUnavailable) {
		t.Fatalf("dial without the scope: %v, want %s", err, TargetGateUnavailable)
	}
	if called {
		t.Fatal("base dialled without a scope in ctx")
	}
}

// The base dialer of PinnedDialerDirectBase is also the dial of the un-gated
// paths: with the gate off, the hop is opened by base exactly as received.
func TestPinnedDialerDirectBaseGateOffUsesBase(t *testing.T) {
	g, _ := dialGate(t)
	var got []string
	base := func(ctx context.Context, network, addr string) (net.Conn, error) {
		got = append(got, addr)
		return nil, errors.New("stop after recording")
	}
	dial := PinnedDialerDirectBase("http tool", base)
	scope := g.scope
	scope.Enabled = func() bool { return false }
	ctx := WithTargetScope(context.Background(), scope)
	if _, err := dial(ctx, "tcp", "proxy.example.com:8080"); err == nil || !strings.Contains(err.Error(), "stop after recording") {
		t.Fatalf("gate-off dial: %v, want the base dialer's error", err)
	}
	if len(got) != 1 || got[0] != "proxy.example.com:8080" {
		t.Fatalf("gate-off base dialled %v, want the name as received", got)
	}
}
