package agent

import (
	"context"
	"net"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxGlobalProxyHopExemptFromTaskScope(t *testing.T) {
	t.Cleanup(func() { SetSandboxGlobalProxy("") })
	SetSandboxRecordingProxy("", nil)
	SetSandboxGlobalProxy("http://user:pass@127.0.0.1:8888")
	if got := SandboxProxyHop("http://127.0.0.1:8888"); got != "127.0.0.1:8888" {
		t.Fatalf("global proxy hop = %q, want 127.0.0.1:8888", got)
	}
	if got := SandboxProxyHop("socks5h://127.0.0.1:8888"); got != "127.0.0.1:8888" {
		t.Fatalf("global proxy hop (socks5h) = %q", got)
	}
	if got := SandboxProxyHop("http://127.0.0.1:9999"); got != "" {
		t.Fatalf("unrelated proxy matched hop: %q", got)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	SetSandboxGlobalProxy("http://" + ln.Addr().String())
	hop := SandboxProxyHop("http://" + ln.Addr().String())
	pol, err := sandbox.NewEgressPolicy("t1", []string{"allowed.example"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	policyFn := func(context.Context) *sandbox.EgressPolicy { return pol }
	// Loopback is not in the task scope, but the Global Proxy hop is exempt.
	conn, err := sandboxScopeDialContextDynamic("WebFetch", policyFn, hop, nil)(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("global proxy hop refused: %v", err)
	}
	conn.Close()
}
