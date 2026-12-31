package sandbox

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/internal/egressroute/routetest"
)

func TestPanelPolicyUsesVPNDNS(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Host("target.example", "93.184.216.34")
	vpn.Use(false, false)
	pol := &EgressPolicy{}
	ips, err := pol.resolve(context.Background(), "target.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "93.184.216.34" {
		t.Errorf("got %v, %v", ips, err)
	}
	if n := local.Load(); n != 0 {
		t.Errorf("the local DNS was asked %d times", n)
	}
}
