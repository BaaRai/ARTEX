package server

import (
	"context"
	"net"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func TestNewVerifyReplayDialerHonorsPortScopedCIDR(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("1", nil, []string{"93.184.216.34/32:8443"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var dialed string
	fakeTunnel := func(_ context.Context, _, _, addr, _ string) (net.Conn, error) {
		dialed = addr
		return nil, net.ErrClosed
	}
	dialer := newVerifyReplayDialer(pol, nil, false, nil, fakeTunnel, true)
	if _, err = dialer(t.Context(), "tcp", "93.184.216.34:8443"); dialed != "93.184.216.34:8443" {
		t.Fatalf("port-scoped CIDR 8443 rejected before tunnel dial: dialed=%q err=%v", dialed, err)
	}
	dialed = ""
	if _, err = dialer(t.Context(), "tcp", "93.184.216.34:9443"); dialed != "" || err == nil {
		t.Fatalf("disallowed port 9443 should be blocked: dialed=%q err=%v", dialed, err)
	}
}
