package vpn

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// maxHostAddrs is how many addresses of one VPN server name are used.
const maxHostAddrs = 4

// endpoint is where encrypted traffic may go.
type endpoint struct {
	proto string // udp or tcp
	addr  netip.AddrPort
}

// lookupFunc is the LookupNetIP of a net.Resolver.
type lookupFunc func(ctx context.Context, network, host string) ([]netip.Addr, error)

// resolveServer returns the addresses of a VPN server, IPv4 first. This is the
// one kind of name that the container's own resolver is asked for: there is no
// tunnel yet to look it up through.
func resolveServer(ctx context.Context, lookup lookupFunc, host string) []netip.Addr {
	// The final dot keeps the resolver from adding a search domain.
	found, err := lookup(ctx, "ip", strings.TrimSuffix(host, ".")+".")
	if err != nil {
		return nil
	}
	var ips []netip.Addr
	for _, ip := range found {
		ip = ip.Unmap()
		if ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast() && !slices.Contains(ips, ip) {
			ips = append(ips, ip)
		}
	}
	slices.SortStableFunc(ips, func(a, b netip.Addr) int { return a.BitLen() - b.BitLen() })
	return ips[:min(len(ips), maxHostAddrs)]
}

// narrowServers leaves only the server in use in the firewall, once a tunnel has
// chosen one of several.
func narrowServers(ctx context.Context, allow func(context.Context, []endpoint) error, servers []endpoint, used netip.AddrPort) error {
	used = netip.AddrPortFrom(used.Addr().Unmap(), used.Port())
	var left []endpoint
	for _, s := range servers {
		if s.addr == used {
			left = append(left, s)
		}
	}
	if len(left) == 0 || allow(ctx, left) != nil {
		return faultFirewall
	}
	return nil
}

func splitEndpoint(s string) (host string, port uint16, err error) {
	host, text, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	n, err := strconv.ParseUint(text, 10, 16)
	return host, uint16(n), err
}
