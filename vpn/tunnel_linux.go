package vpn

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

// NewTunnel returns the Tunnel for a kind of VPN file.
func NewTunnel(kind vpnconf.Kind) Tunnel {
	if kind == vpnconf.KindOpenVPN {
		return &openvpnTunnel{}
	}
	return &wireguardTunnel{}
}

// deviceDialer returns a Dialer whose sockets are bound to device. If that
// fails, for example because the device is gone, so does the dial. addr must be
// an IP address and port: nothing is looked up here.
func deviceDialer(device string) Dialer {
	d := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		if err := c.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), device) }); err != nil {
			return err
		}
		return bindErr
	}}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if _, err := netip.ParseAddrPort(addr); err != nil || device == "" {
			return nil, ErrBlocked
		}
		return d.DialContext(ctx, network, addr)
	}
}

// containerLookup asks the resolver of the container. Only lookupServers uses
// it, while the dnsWindow is open.
func containerLookup(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return (&net.Resolver{PreferGo: true}).LookupNetIP(ctx, network, host)
}

type eventFunc = func(vpnapi.State, string)

// plumbing is the part of a tunnel that both protocols share: the addresses and
// routes of the device, the route to the server and the firewall.
type plumbing struct {
	pinned []pinnedServer
}

type pinnedServer struct {
	addr netip.Addr
	via  hop
}

// pin fixes the present route to server, so that routes of the tunnel cannot
// send its encrypted traffic into the tunnel itself.
func (p *plumbing) pin(ctx context.Context, server netip.Addr) error {
	if slices.ContainsFunc(p.pinned, func(s pinnedServer) bool { return s.addr == server }) {
		return nil
	}
	out, err := runCommand(ctx, "", "ip", "-json", "route", "get", server.String())
	if err != nil {
		return faultNoAnswer
	}
	via, err := parseRouteGet(out)
	if err != nil || via.device == tunnelDevice {
		return faultNoAnswer
	}
	// Noted first: ip may be interrupted after it has set the route.
	p.pinned = append(p.pinned, pinnedServer{server, via})
	if _, err := runCommand(ctx, "", "ip", pinArgs("replace", server, via)...); err != nil {
		return faultDevice
	}
	return nil
}

// configure sets the device up as n says and returns the routes in place.
func (p *plumbing) configure(ctx context.Context, n network, events eventFunc) (network, error) {
	if n.has6() && ipv6Disabled() {
		n.drop6()
		events("", "IPv6 is turned off in this container, so IPv6 addresses are blocked.")
	}
	if len(n.addrs) == 0 {
		return n, faultDevice
	}
	if strictReversePath() {
		events("", "net.ipv4.conf.all.rp_filter is 1 (strict), which drops the answers from the tunnel. Set it to 2.")
	}
	local, err := localNetworks()
	if err != nil {
		return n, faultDevice
	}
	skipped := 0
	if n.routes, skipped = planRoutes(n.routes, local); skipped > 0 {
		events("", "Skipped "+strconv.Itoa(skipped)+" routes that overlap the container's own network.")
	}
	v4, v6 := ipCommands(n)
	if _, err := runCommand(ctx, v4, "ip", "-4", "-batch", "-"); err != nil {
		return n, faultDevice
	}
	if v6 != "" {
		if _, err := runCommand(ctx, v6, "ip", "-6", "-batch", "-"); err != nil {
			return n, faultDevice
		}
	}
	return n, nil
}

// clear undoes pin and withdraws the server from the firewall. The addresses
// and other routes go with the device.
func (p *plumbing) clear() error {
	ctx := context.Background()
	if err := allowServers(ctx, nil); err != nil {
		return err // the routes are left for the next call
	}
	var err error
	for _, s := range p.pinned {
		if _, delErr := runCommand(ctx, "", "ip", pinArgs("del", s.addr, s.via)...); delErr != nil {
			err = errRouteLeft
		}
	}
	p.pinned = nil
	return err
}

// localNetworks returns the networks that the container is in.
func localNetworks() ([]netip.Prefix, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var networks []netip.Prefix
	for _, i := range interfaces {
		if i.Name == tunnelDevice || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				networks = append(networks, p.Masked())
			}
		}
	}
	return networks, nil
}

func ipv6Disabled() bool {
	raw, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + tunnelDevice + "/disable_ipv6")
	return err != nil || strings.TrimSpace(string(raw)) != "0"
}

func strictReversePath() bool {
	// The kernel uses the larger value of the two.
	strictest := 0
	for _, name := range []string{"all", tunnelDevice} {
		raw, _ := os.ReadFile("/proc/sys/net/ipv4/conf/" + name + "/rp_filter")
		n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
		strictest = max(strictest, n)
	}
	return strictest == 1
}

func deviceCounters() (rx, tx uint64) {
	read := func(name string) uint64 {
		raw, _ := os.ReadFile("/sys/class/net/" + tunnelDevice + "/statistics/" + name)
		n, _ := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
		return n
	}
	return read("rx_bytes"), read("tx_bytes")
}
