package intercept

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/internal/egressroute"
	"github.com/Autumn-27/artex/internal/egressroute/routetest"
)

func TestTargetGateUsesVPNDNS(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Host("target.example", "192.0.2.7")
	vpn.Use(false, false)
	cache := newResolveCache(systemResolver{})
	res, err := cache.lookup(context.Background(), "target.example", true)
	if err != nil || len(res.ips) != 1 || res.ips[0] != "192.0.2.7" {
		t.Errorf("got %+v, %v", res, err)
	}
	if _, err := cache.lookup(context.Background(), "missing.example", true); !errors.Is(err, errNoSuchHost) {
		t.Errorf("err = %v, want %v", err, errNoSuchHost)
	}
	if n := local.Load(); n != 0 {
		t.Errorf("the local DNS was asked %d times", n)
	}
}

func TestPinnedDialerUsesVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	if _, err := PinnedDialer("WebFetch", false)(context.Background(), "tcp", "target.example:80"); err == nil {
		t.Error("connected to a target the VPN refused")
	}
	if got := vpn.Targets(); len(got) != 1 || got[0] != "target.example:80" {
		t.Errorf("the VPN was asked for %q", got)
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
}

func TestUDPIsRefusedOnTheVPN(t *testing.T) {
	local := routetest.LocalDNS(t)
	vpn := routetest.Start(t)
	vpn.Use(false, false)
	i := New(nil)
	for name, resolve := range map[string]func(context.Context, string) error{
		"interceptor": func(ctx context.Context, addr string) error { _, err := i.ResolveUDP4(ctx, addr); return err },
		"nil interceptor": func(ctx context.Context, addr string) error {
			_, err := (*Interceptor)(nil).ResolveUDP4(ctx, addr)
			return err
		},
		"pinned": func(ctx context.Context, addr string) error {
			_, err := PinnedUDP4Resolver("socks5-udp", false)(ctx, addr)
			return err
		},
	} {
		for _, addr := range []string{"target.example:53", "192.0.2.7:53"} {
			if err := resolve(context.Background(), addr); !errors.Is(err, egressroute.ErrUDP) {
				t.Errorf("%s, %s: err = %v", name, addr, err)
			}
		}
	}
	if local.Load() != 0 {
		t.Error("the local DNS was asked")
	}
}
