package vpn

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// tunnelMetric is above the metric of the container's own routes. Traffic that
// is not bound to the tunnel, such as replies to SOCKS clients, goes on using
// those; a relayed socket is bound to the tunnel and finds only its routes.
const tunnelMetric = 5000

const minMTU, maxMTU = 576, 65535

// network is how the tunnel device is to be configured.
type network struct {
	addrs  []netip.Addr
	routes []netip.Prefix
	mtu    int
}

func (n *network) has6() bool { return slices.ContainsFunc(n.addrs, netip.Addr.Is6) }

// drop6 removes everything about IPv6. Its targets are then blocked.
func (n *network) drop6() {
	n.addrs = slices.DeleteFunc(n.addrs, netip.Addr.Is6)
	n.routes = slices.DeleteFunc(n.routes, func(p netip.Prefix) bool { return p.Addr().Is6() })
}

// planRoutes cleans the routes of a VPN up. One that is narrower than a
// network of the container itself is left out, since it would take the replies
// to clients in that network into the tunnel.
func planRoutes(want, local []netip.Prefix) (routes []netip.Prefix, skipped int) {
	for _, p := range want {
		p = p.Masked()
		if !p.IsValid() || slices.Contains(routes, p) {
			continue
		}
		if slices.ContainsFunc(local, func(l netip.Prefix) bool {
			return l.Bits() < p.Bits() && l.Masked().Contains(p.Addr())
		}) {
			skipped++
			continue
		}
		routes = append(routes, p)
	}
	return routes, skipped
}

// ipCommands returns the input of "ip -4 -batch -" and "ip -6 -batch -" that
// configures the device. Addresses are added as single hosts, so that the
// kernel adds no route for their subnet by itself.
func ipCommands(n network) (v4, v6 string) {
	var out4, out6 strings.Builder
	fmt.Fprintf(&out4, "link set dev %s mtu %d up\n", tunnelDevice, n.mtu)
	pick := func(ip netip.Addr) *strings.Builder {
		if ip.Is4() {
			return &out4
		}
		return &out6
	}
	for _, ip := range n.addrs {
		fmt.Fprintf(pick(ip), "address add %s/%d dev %s\n", ip, ip.BitLen(), tunnelDevice)
	}
	for _, p := range n.routes {
		// Without an address of the family the route could not be used.
		if slices.ContainsFunc(n.addrs, func(ip netip.Addr) bool { return ip.Is4() == p.Addr().Is4() }) {
			fmt.Fprintf(pick(p.Addr()), "route add %s dev %s metric %d\n", p, tunnelDevice, tunnelMetric)
		}
	}
	return out4.String(), out6.String()
}

// hop is how the container reaches a VPN server.
type hop struct {
	device  string
	gateway string // empty if the server is on the link
}

// parseRouteGet reads the output of "ip -json route get".
func parseRouteGet(raw []byte) (hop, error) {
	var routes []struct {
		Device  string `json:"dev"`
		Gateway string `json:"gateway"`
	}
	if json.Unmarshal(raw, &routes) != nil || len(routes) != 1 || routes[0].Device == "" {
		return hop{}, errors.New("no route to the VPN server")
	}
	if g := routes[0].Gateway; g != "" {
		if _, err := netip.ParseAddr(g); err != nil {
			return hop{}, errors.New("unexpected gateway")
		}
	}
	return hop{device: routes[0].Device, gateway: routes[0].Gateway}, nil
}

// pinArgs are the arguments of ip that add or delete the route which keeps the
// encrypted traffic to server out of the tunnel's own routes.
func pinArgs(action string, server netip.Addr, via hop) []string {
	args := []string{"route", action, fmt.Sprintf("%s/%d", server, server.BitLen())}
	if via.gateway != "" {
		args = append(args, "via", via.gateway)
	}
	return append(args, "dev", via.device)
}
