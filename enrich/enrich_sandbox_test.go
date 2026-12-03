package enrich

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// A probe scheduled while ARTEX_SANDBOX=required must use the task egress policy,
// not the recording proxy: loopback, IMDS and RFC1918 are refused even when the
// target name is in scope and resolves there.
func TestSandboxPolicyBlocksInternalProbes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	policy, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	e := New(nil, nil, 1)
	e.SetSandboxPolicy(func(context.Context) *sandbox.EgressPolicy { return policy })
	defer e.Close()

	for _, target := range []string{
		"http://127.0.0.1:" + strconv.Itoa(port) + "/",
		"http://169.254.169.254/",
		"http://10.0.0.1/",
		"http://allowed.example:" + strconv.Itoa(port) + "/",
	} {
		e.doHTTP(context.Background(), 1, target)
	}
	select {
	case <-accepted:
		t.Fatal("a sandboxed probe connected to a forbidden target")
	case <-time.After(100 * time.Millisecond):
	}
}

// The sandbox dialer resolves and pins the target itself: a name in scope that
// answers a private address is refused before any connection, even when the URL
// check is bypassed.
func TestSandboxDialerPinsResolvedAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- struct{}{}
			c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	policy, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policy.Resolver = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := sandboxClient(policy).Get("http://allowed.example:" + strconv.Itoa(port) + "/"); err == nil {
		t.Fatal("the sandbox dialer connected to a name resolving to loopback")
	}
	select {
	case <-accepted:
		t.Fatal("the sandbox dialer opened a connection to loopback")
	case <-time.After(100 * time.Millisecond):
	}
}

// A target explicitly inside the task scope CIDRs still probes normally through
// the sandbox transport.
func TestSandboxClientAllowsScopedTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	policy, err := sandbox.NewEgressPolicy("t1", nil, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := sandboxClient(policy).Get(srv.URL)
	if err != nil {
		t.Fatalf("scoped target refused: %v", err)
	}
	resp.Body.Close()
}
