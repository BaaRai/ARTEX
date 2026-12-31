package vpn

import (
	"fmt"
	"net/netip"
	"strings"
)

// dnsRule lets DNS out to servers, or to any address if there are none.
type dnsRule struct{ servers []netip.Addr }

func (r *dnsRule) lines() []string {
	const ports = "meta l4proto { tcp, udp } th dport 53 accept"
	if len(r.servers) == 0 {
		return []string{ports}
	}
	var lines []string
	for _, ip := range r.servers {
		family := "ip"
		if ip.Is6() {
			family = "ip6"
		}
		lines = append(lines, fmt.Sprintf("%s daddr %s %s", family, ip, ports))
	}
	return lines
}

// nftRuleset returns the whole firewall as input for "nft -f -", which applies
// it in one transaction: there is no moment without the drop policy.
//
//   - Only the VPN servers can be reached outside the tunnel, and only on their
//     address, protocol and port.
//   - Clients of the SOCKS and control ports, which are TCP, get replies. That
//     is the only rule that asks conntrack, and it takes neither UDP nor packets
//     in the original direction: a flow that this container started ends with
//     the rule that let it out, be that a server's or the one for DNS.
//   - dns is given only while the server is looked up, see dnsWindow.
//   - Neighbour discovery is what ARP is to IPv4. It cannot leave the link.
//   - Nothing is forwarded, and nothing in the VPN can connect to this
//     container.
func nftRuleset(servers []endpoint, dns *dnsRule) string {
	var rules strings.Builder
	seen := map[endpoint]bool{}
	for _, s := range servers {
		if seen[s] {
			continue
		}
		seen[s] = true
		family := "ip"
		if s.addr.Addr().Is6() {
			family = "ip6"
		}
		fmt.Fprintf(&rules, "\t\t%s daddr %s %s dport %d accept\n", family, s.addr.Addr(), s.proto, s.addr.Port())
	}
	if dns != nil {
		for _, line := range dns.lines() {
			rules.WriteString("\t\t" + line + "\n")
		}
	}
	return `table inet artex_vpn
delete table inet artex_vpn
table inet artex_vpn {
	chain output {
		type filter hook output priority filter; policy drop;
		oifname "lo" accept
		oifname "` + tunnelDevice + `" accept
		meta l4proto tcp ct direction reply ct state established accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } ip6 hoplimit 255 accept
` + rules.String() + `	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
	chain input {
		type filter hook input priority filter; policy accept;
		iifname "` + tunnelDevice + `" ct state established,related accept
		iifname "` + tunnelDevice + `" drop
	}
}
`
}
