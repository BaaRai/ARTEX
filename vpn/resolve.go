package vpn

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/vpnapi"
	"github.com/Autumn-27/artex/internal/vpnconf"
)

// resolveTimeout bounds all lookups of one attempt together.
const resolveTimeout = 10 * time.Second

// dnsWindow lets DNS out of the container outside the tunnel. Docker's own
// resolver needs this: it listens on loopback, but sends the queries on from
// within the container's network.
type dnsWindow interface {
	open(ctx context.Context) error
	// close must also undo an open that has failed half way.
	close(ctx context.Context) error
}

// withServerAddrs returns the configuration of s with addresses in place of the
// names of the VPN servers, so that a Tunnel has nothing to look up. DNS may
// leave the container only while this function runs, and only if there is a name.
//
// It does not return before the window is closed. If that fails, the attempt
// ends in the state error, and since the session is not done until then, no
// other tunnel can start either.
func (m *Manager) withServerAddrs(s *session, a *attempt) (*vpnconf.Config, *Fault) {
	names := serverNames(s.cfg)
	addrs := map[string][]netip.Addr{}
	if len(names) > 0 {
		if !m.beginLookup(a) {
			return nil, faultConnect
		}
		defer m.endLookup()
		err := m.window.open(s.ctx)
		if err == nil {
			addrs = lookupServers(s.ctx, m.lookup, names)
		}
		if !m.closeWindow(s, a) {
			return nil, faultDNSRule
		}
		if err != nil {
			return nil, faultFirewall
		}
	}
	return withAddrs(s.cfg, addrs)
}

// beginLookup reports whether DNS may be let out for a: it is the current
// attempt and no tunnel is open for traffic. Until endLookup none can be opened
// (see connected), so nothing relayed exists or starts in between.
func (m *Manager) beginLookup(a *attempt) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.attempt != a || m.link != nil || m.state == vpnapi.StateConnected {
		return false
	}
	m.lookingUp = true
	return true
}

func (m *Manager) endLookup() {
	m.mu.Lock()
	m.lookingUp = false
	m.mu.Unlock()
}

// closeWindow returns once the window is closed, however long that takes, and
// whether it closed at once. The end of the session does not stop it.
func (m *Manager) closeWindow(s *session, a *attempt) bool {
	closed := func() bool { return m.window.close(context.Background()) == nil }
	if closed() {
		return true
	}
	m.fail(s, a, faultDNSRule)
	m.retryCleanup("The firewall still lets DNS out. Trying again to close it.", closed)
	return false
}

// serverNames returns the host names among the servers of cfg.
func serverNames(cfg *vpnconf.Config) []string {
	var names []string
	for _, server := range cfg.Endpoints {
		host, _, err := splitEndpoint(server)
		if err != nil || slices.Contains(names, host) {
			continue
		}
		if _, err := netip.ParseAddr(host); err != nil {
			names = append(names, host)
		}
	}
	return names
}

// lookupServers looks the names up, all at once. Those without an address are
// left out. Nothing is being looked up any more when it returns.
func lookupServers(ctx context.Context, lookup lookupFunc, names []string) map[string][]netip.Addr {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	found := make([][]netip.Addr, len(names))
	var lookups sync.WaitGroup
	for i, name := range names {
		lookups.Go(func() { found[i] = resolveServer(ctx, lookup, name) })
	}
	lookups.Wait()
	addrs := map[string][]netip.Addr{}
	for i, name := range names {
		addrs[name] = found[i]
	}
	return addrs
}

// withAddrs returns a copy of cfg with the servers as addresses.
func withAddrs(cfg *vpnconf.Config, addrs map[string][]netip.Addr) (*vpnconf.Config, *Fault) {
	out := *cfg
	if cfg.Kind == vpnconf.KindOpenVPN {
		text, _, fault := replaceRemotes(cfg.OpenVPN, addrs)
		out.OpenVPN = text
		return &out, fault
	}
	wg := *cfg.WG
	wg.Peers = slices.Clone(wg.Peers)
	for i := range wg.Peers {
		p := &wg.Peers[i]
		if p.Endpoint == "" {
			continue
		}
		host, port, err := splitEndpoint(p.Endpoint)
		if err != nil {
			return nil, faultServerName
		}
		ips := hostAddrs(host, addrs)
		if len(ips) == 0 {
			return nil, faultServerName
		}
		p.Endpoint = netip.AddrPortFrom(ips[0], port).String()
	}
	out.WG = &wg
	return &out, nil
}

// hostAddrs returns the addresses of host, which may be one itself.
func hostAddrs(host string, addrs map[string][]netip.Addr) []netip.Addr {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip.Unmap()}
	}
	return addrs[host]
}

// upstreamDNS returns the DNS servers that the lookups of the container go to,
// or nil if they cannot be told. That is the case for a server on loopback, such
// as Docker's: it sends queries on to others, which resolv.conf names at most in
// a comment.
func upstreamDNS(resolvConf string) []netip.Addr {
	var servers []netip.Addr
	for line := range strings.Lines(resolvConf) {
		words := strings.Fields(line)
		if len(words) < 2 || words[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(words[1])
		if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
			return nil
		}
		servers = append(servers, ip.WithZone("").Unmap())
	}
	return servers
}
