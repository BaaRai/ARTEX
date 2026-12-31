//go:build !linux

package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

var errUnsupported = errors.New("artex-vpn runs on Linux only")

// InstallFirewall is supported on Linux only.
func InstallFirewall(context.Context) error { return errUnsupported }

// NewTunnel returns a Tunnel that cannot be brought up.
func NewTunnel(vpnconf.Kind) Tunnel { return unsupportedTunnel{} }

type unsupportedTunnel struct{}

func (unsupportedTunnel) Up(context.Context, *vpnconf.Config, string, string, func(vpnapi.State, string)) (Info, error) {
	return Info{}, &Fault{Text: "The VPN runs on Linux only.", Permanent: true}
}
func (unsupportedTunnel) Down() error               { return nil }
func (unsupportedTunnel) Counters() (rx, tx uint64) { return 0, 0 }

func containerLookup(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errUnsupported
}

type firewallWindow struct{}

func (firewallWindow) open(context.Context) error  { return errUnsupported }
func (firewallWindow) close(context.Context) error { return nil }

func deviceDialer(string) Dialer {
	return func(context.Context, string, string) (net.Conn, error) { return nil, errUnsupported }
}
