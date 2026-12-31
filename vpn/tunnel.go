// Package vpn is the artex-vpn service: one WireGuard or OpenVPN tunnel, and
// the SOCKS5 server, DNS relay and control API in front of it.
//
// The VPN exists to hide the user's real address. While the tunnel is not up
// every relayed connection and DNS query fails; nothing falls back to another
// interface. Three layers enforce this independently: the Manager only dials
// while connected, every relayed socket is bound to the tunnel device, and the
// firewall drops whatever else tries to leave the container.
package vpn

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

// tunnelDevice is the name of the tunnel's network device. The firewall rules
// name it too.
const tunnelDevice = "tun0"

// ErrBlocked means that a connection was refused because the tunnel is not
// connected or does not carry the address.
var ErrBlocked = errors.New("blocked: the VPN is not connected or does not carry this address")

// errRouteLeft means that all is removed but the container's route to the VPN
// server, which lets nothing out by itself.
var errRouteLeft = errors.New("The route to the VPN server could not be removed.")

// Tunnel is one attempt to bring a VPN up. It is used once: one Up, then Down,
// which is called even if Up failed.
type Tunnel interface {
	// Up returns when the tunnel carries traffic. The servers in cfg are IP
	// addresses: nothing may be looked up, and DNS would be dropped. An error that is a *Fault is
	// shown to the user, any other is not.
	//
	// events may be called from any goroutine, also after Down. StateReconnecting
	// reports that the tunnel was lost, StateError that trying again is useless;
	// the text is then shown as Status.Error and must be a fixed one. An empty
	// state only adds the text to the log.
	Up(ctx context.Context, cfg *vpnconf.Config, user, pass string, events func(vpnapi.State, string)) (Info, error)
	// Down removes the tunnel and what the firewall allows for it. It is called
	// again until it succeeds, and no other tunnel starts before. errRouteLeft
	// counts as success.
	Down() error
	Counters() (rx, tx uint64) // /sys/class/net/tun0/statistics
}

// Info describes a tunnel that is up.
type Info struct {
	Device string
	IPs    []netip.Addr
	Server string
	DNS    []netip.Addr // pushed by the server; not those of the file
	// Routes is what the tunnel carries. Other addresses are blocked. The check
	// cannot be left to the kernel: for a socket bound to a device Linux takes
	// an IPv4 address without a route to be on that link.
	Routes []netip.Prefix
}

// Dialer connects to an IP address and port.
type Dialer func(ctx context.Context, network, addr string) (net.Conn, error)

// Fault is a failure with a fixed text that may be shown to the user.
type Fault struct {
	Text string
	// Permanent faults are not retried.
	Permanent bool
}

func (f *Fault) Error() string { return f.Text }

var (
	faultNoDNS        = &Fault{Text: "The VPN gave no DNS server. Set one in the profile's DNS field.", Permanent: true}
	faultLogin        = &Fault{Text: "The VPN server refused the username or password.", Permanent: true}
	faultNeedsLogin   = &Fault{Text: "This VPN needs a username and password.", Permanent: true}
	faultOneTimeCode  = &Fault{Text: "This VPN asks for a one-time code, which is not supported.", Permanent: true}
	faultEncryptedKey = &Fault{Text: "The private key in the VPN file is encrypted, which is not supported.", Permanent: true}
	faultConnect      = &Fault{Text: "The VPN connection failed."}
	faultNoAnswer     = &Fault{Text: "The VPN server did not answer."}
	faultLost         = &Fault{Text: "The VPN connection was lost."}
	faultServerName   = &Fault{Text: "The address of the VPN server could not be found."}
	faultFirewall     = &Fault{Text: "The firewall rules could not be set."}
	faultDNSRule      = &Fault{Text: "The firewall rule for DNS could not be removed, so the VPN was not started.", Permanent: true}
	faultDevice       = &Fault{Text: "The tunnel device could not be set up."}
)
