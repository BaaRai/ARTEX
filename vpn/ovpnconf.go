package vpn

import (
	"iter"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/vpnconf"
)

const (
	ovpnDefaultPort = "1194"
	ovpnDefaultMTU  = 1500
	// maxRemotes is what OpenVPN accepts in one file.
	maxRemotes = 64
	// ovpnServerTimeout is how long one server may take to answer at all.
	ovpnServerTimeout = 15 * time.Second
)

// configLines yields the lines of a sanitized OpenVPN text. block is the name
// of the inline block the line is in, tags included, or empty.
func configLines(text string) iter.Seq2[string, string] {
	return func(yield func(block, line string) bool) {
		block := ""
		for line := range strings.Lines(text) {
			line = strings.TrimSuffix(line, "\n")
			if block == "" && strings.HasPrefix(line, "<") {
				block = strings.Trim(line, "<>")
			}
			if !yield(block, line) {
				return
			}
			if line == "</"+block+">" {
				block = ""
			}
		}
	}
}

// inlineBlocks yields the content lines of the inline blocks.
func inlineBlocks(text string) iter.Seq2[string, string] {
	return func(yield func(block, line string) bool) {
		for block, line := range configLines(text) {
			if block != "" && !strings.HasPrefix(line, "<") && !yield(block, line) {
				return
			}
		}
	}
}

// replaceRemotes replaces the host names in the remote lines of a sanitized
// OpenVPN text by their addresses in addrs, so that openvpn looks nothing up
// itself and goes only where the firewall lets it. Servers without an address
// are left out.
func replaceRemotes(text string, addrs map[string][]netip.Addr) (string, []endpoint, *Fault) {
	type remote struct{ host, port, proto string }
	var remotes []remote
	var out strings.Builder
	port, proto := ovpnDefaultPort, "udp"
	for block, line := range configLines(text) {
		if block == "" {
			words := strings.Fields(line)
			switch {
			case len(words) >= 2 && words[0] == "remote":
				r := remote{host: words[1]}
				if len(words) > 2 {
					r.port = words[2]
				}
				if len(words) > 3 {
					r.proto = words[3]
				}
				remotes = append(remotes, r)
				continue
			case len(words) == 2 && words[0] == "port":
				port = words[1]
			case len(words) == 2 && words[0] == "proto":
				proto = words[1]
			}
		}
		out.WriteString(line + "\n")
	}

	var servers []endpoint
	for _, r := range remotes {
		if r.port == "" {
			r.port = port
		}
		if r.proto == "" {
			r.proto = proto
		}
		number, err := strconv.ParseUint(r.port, 10, 16)
		if err != nil {
			return "", nil, faultConnect
		}
		for _, ip := range hostAddrs(r.host, addrs) {
			if strings.Contains(r.proto, "4") && !ip.Is4() || strings.Contains(r.proto, "6") && !ip.Is6() {
				continue
			}
			s := endpoint{proto: r.proto[:3], addr: netip.AddrPortFrom(ip, uint16(number))}
			if slices.Contains(servers, s) || len(servers) == maxRemotes {
				continue
			}
			servers = append(servers, s)
			out.WriteString("remote " + ip.String() + " " + r.port + " " + r.proto + "\n")
		}
	}
	if len(servers) == 0 {
		return "", nil, faultServerName
	}
	return out.String(), servers, nil
}

// openvpnArgs are the arguments of the openvpn binary. It may write to dir only:
// the container is read-only, /tmp included. Those after --config override the
// file.
func openvpnArgs(dir, config, socket string, major, minor int) []string {
	args := []string{
		"--config", config,
		"--dev", tunnelDevice, "--dev-type", "tun", "--disable-dco",
		"--script-security", "0",
		"--tmp-dir", dir, // it refuses to start if it cannot write there
		"--route-noexec", "--ifconfig-noexec",
		"--server-poll-timeout", strconv.Itoa(int(ovpnServerTimeout / time.Second)),
		"--verb", "3", // logs the options that the server pushes
		// openvpn connects to the socket and exits when it is closed.
		"--management", socket, "unix", "--management-client",
		"--management-query-passwords", "--management-hold",
	}
	if major > 2 || major == 2 && minor >= 7 {
		// From 2.7 on a script sets the DNS servers unless told otherwise.
		args = append(args, "--dns-updown", "disable")
	}
	return args
}

// parseOpenVPNVersion reads the output of "openvpn --version".
func parseOpenVPNVersion(out string) (major, minor int, ok bool) {
	rest, ok := strings.CutPrefix(out, "OpenVPN ")
	if !ok {
		return 0, 0, false
	}
	parts := strings.SplitN(rest, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	digits := strings.IndexFunc(parts[1], func(r rune) bool { return r < '0' || r > '9' })
	if digits >= 0 {
		parts[1] = parts[1][:digits]
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	return major, minor, err1 == nil && err2 == nil
}

// ovpnOptions collects the options, of the file and pushed by the server, that
// artex-vpn applies instead of openvpn.
type ovpnOptions struct {
	network
	dns []netip.Addr
	// skippedRoutes counts routes that would lead around the tunnel or that
	// name a host.
	skippedRoutes int
}

func (o *ovpnOptions) applyFile(cfg *vpnconf.Config) {
	for block, line := range configLines(cfg.OpenVPN) {
		if block == "" {
			o.apply(line)
		}
	}
	o.dns = nil // the Manager reads those of the file itself
}

// apply reads one option and ignores those of no concern.
func (o *ovpnOptions) apply(line string) {
	words := strings.Fields(strings.ReplaceAll(line, `"`, ""))
	if len(words) == 0 {
		return
	}
	args := words[1:]
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch words[0] {
	case "ifconfig":
		ip, err := netip.ParseAddr(arg(0))
		if err != nil || !ip.Is4() {
			return
		}
		o.setAddr(ip)
		// The second argument is a netmask or, point to point, the other end.
		if subnet, ok := maskedPrefix(ip, arg(1)); ok {
			o.routes = append(o.routes, subnet)
		} else if peer, err := netip.ParseAddr(arg(1)); err == nil && peer.Is4() {
			o.routes = append(o.routes, netip.PrefixFrom(peer, 32))
		}
	case "ifconfig-ipv6":
		p, err := netip.ParsePrefix(arg(0))
		if err != nil || !p.Addr().Is6() {
			return
		}
		o.setAddr(p.Addr())
		o.routes = append(o.routes, p.Masked())
	case "route":
		ip, err := netip.ParseAddr(arg(0))
		mask := arg(1)
		if mask == "" || mask == "default" {
			mask = "255.255.255.255"
		}
		p, ok := maskedPrefix(ip, mask)
		if err != nil || !ok || !throughTunnel(arg(2)) {
			o.skippedRoutes++
			return
		}
		o.routes = append(o.routes, p)
	case "route-ipv6":
		p, err := netip.ParsePrefix(arg(0))
		if err != nil || !p.Addr().Is6() || !throughTunnel(arg(1)) {
			o.skippedRoutes++
			return
		}
		o.routes = append(o.routes, p.Masked())
	case "redirect-gateway":
		if !slices.Contains(args, "!ipv4") {
			o.routes = append(o.routes, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
		}
		if slices.Contains(args, "ipv6") {
			o.routes = append(o.routes, netip.PrefixFrom(netip.IPv6Unspecified(), 0))
		}
	case "tun-mtu":
		if mtu, err := strconv.Atoi(arg(0)); err == nil && mtu >= minMTU && mtu <= maxMTU {
			o.mtu = mtu
		}
	case "dhcp-option":
		if strings.EqualFold(arg(0), "DNS") || strings.EqualFold(arg(0), "DNS6") {
			o.addDNS(arg(1))
		}
	case "dns": // dns server <n> address <address>[:port] ...
		if arg(0) == "server" && arg(2) == "address" {
			for _, a := range args[3:] {
				o.addDNS(a)
			}
		}
	}
}

// setAddr replaces the address of the same family.
func (o *ovpnOptions) setAddr(ip netip.Addr) {
	o.addrs = slices.DeleteFunc(o.addrs, func(old netip.Addr) bool { return old.Is4() == ip.Is4() })
	o.addrs = append(o.addrs, ip)
}

// addDNS takes an address, optionally with port 53.
func (o *ovpnOptions) addDNS(s string) {
	if host, port, err := net.SplitHostPort(s); err == nil && port == "53" {
		s = host
	}
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	if err == nil && ip.Zone() == "" && !slices.Contains(o.dns, ip.Unmap()) {
		o.dns = append(o.dns, ip.Unmap())
	}
}

// throughTunnel reports whether the gateway of a route is the tunnel. The words
// net_gateway and remote_host stand for ways around it.
func throughTunnel(gateway string) bool {
	switch gateway {
	case "", "default", "vpn_gateway":
		return true
	}
	// Any address is reached by the tunnel device, where the route is put.
	_, err := netip.ParseAddr(gateway)
	return err == nil
}

// maskedPrefix returns the network of ip with a netmask such as 255.255.0.0.
func maskedPrefix(ip netip.Addr, mask string) (netip.Prefix, bool) {
	m, err := netip.ParseAddr(mask)
	if err != nil || !m.Is4() || !ip.Is4() {
		return netip.Prefix{}, false
	}
	raw := m.As4()
	ones, bits := net.IPMask(raw[:]).Size()
	if bits != 32 { // not contiguous
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(ip, ones).Masked(), true
}
